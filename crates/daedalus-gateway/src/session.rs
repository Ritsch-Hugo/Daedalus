//! Une connexion de l'attaquant : authentification, relais vers web-01,
//! capture des frappes.
//!
//! Chaque session authentifiée a un **superviseur** (une tâche). Lui seul
//! décide quand elle s'arrête : ordre `kill`, durée maximale, inactivité, perte
//! du bus, shell jamais ouvert. Le relais des octets tourne dans une sous-
//! future que le superviseur peut annuler à tout moment, même si elle est
//! bloquée sur une écriture vers un client qui ne lit plus.

use std::fs::{File, OpenOptions};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use daedalus_capture::{escape_control, Direction, LineSplitter, Recorder, TRUNCATED_MARK};
use daedalus_types::{
    CloseReason, Envelope, Hostile, Message, SessionClosed, SessionInput, SessionOpened,
};
use russh::client;
use russh::keys::{PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::server::{Auth, Handler, Msg, Session};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Disconnect, MethodKind, MethodSet, Pty,
};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::{timeout, Instant};

use crate::server::{BackendAuth, Shared};

/// Nom d'utilisateur gardé pour le bus : l'attaquant le choisit.
const MAX_USERNAME_CHARS: usize = 64;
/// Terminal par défaut si l'attaquant n'en demande pas.
const DEFAULT_SIZE: (u32, u32) = (80, 24);
/// Une écriture vers le client ou le bus ne doit pas bloquer la fin de session.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

type SharedRecorder = Arc<Mutex<Recorder<File>>>;
type SharedSplitter = Arc<Mutex<LineSplitter>>;

/// Refus qui laisse l'attaquant réessayer. Sans `proceed_with_methods`, russh
/// retire la méthode essayée de la liste : avec le mot de passe seul, le
/// client verrait « aucune méthode » et abandonnerait au premier échec.
fn reject_retry() -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
        partial_success: false,
    }
}

/// Ce que le gestionnaire de l'attaquant envoie à la tâche de relais.
enum Input {
    Data(Vec<u8>),
    Resize(u32, u32),
    Eof,
}

/// Une session ouverte. `finish` (ou, à défaut, la destruction) libère la
/// place, oublie l'ordre `kill` et émet `session_closed`, une seule fois, quelle
/// que soit la façon dont la session finit.
pub(crate) struct SessionGuard {
    shared: Arc<Shared>,
    id: String,
    reason: Mutex<CloseReason>,
    finished: AtomicBool,
}

impl SessionGuard {
    fn set_reason(&self, reason: CloseReason) {
        if let Ok(mut r) = self.reason.lock() {
            *r = reason;
        }
    }

    /// Le message de fin, la première fois seulement.
    fn closing_message(&self) -> Option<Envelope> {
        if self.finished.swap(true, Ordering::AcqRel) {
            return None;
        }
        self.shared.killers.remove(&self.id);
        self.shared.release();
        let reason = self
            .reason
            .lock()
            .map(|r| *r)
            .unwrap_or(CloseReason::Disconnect);
        Some(Envelope::new(
            &self.id,
            Message::SessionClosed(SessionClosed { reason }),
        ))
    }

    async fn finish(&self) {
        if let Some(envelope) = self.closing_message() {
            let _ = timeout(CLEANUP_TIMEOUT, self.shared.bus.send(envelope)).await;
        }
    }

    async fn emit_input(&self, line: String) -> bool {
        let message = Message::SessionInput(SessionInput {
            node: self.shared.cfg.entry_node.clone(),
            line: Hostile::new(line),
        });
        self.shared
            .bus
            .send(Envelope::new(&self.id, message))
            .await
            .is_ok()
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let Some(envelope) = self.closing_message() else {
            return;
        };
        let bus = self.shared.bus.clone();
        // `drop` n'est pas asynchrone : on confie l'envoi à une tâche, si le
        // runtime tourne encore (il peut être en train de s'arrêter).
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = bus.send(envelope).await;
            });
        }
    }
}

/// Tout ce dont le superviseur a besoin pour relayer, prêt à l'ouverture du shell.
struct Relay {
    channel: ChannelId,
    command: Option<Vec<u8>>,
    pty: Option<(String, u32, u32)>,
    rx: mpsc::Receiver<Input>,
    recorder: Option<SharedRecorder>,
    splitter: SharedSplitter,
}

/// Un gestionnaire par connexion TCP (créé par `Listener::new_client`).
pub struct Conn {
    shared: Arc<Shared>,
    peer: Option<SocketAddr>,
    /// Passe à vrai à l'authentification : le délai de connexion ne s'applique plus.
    authed: Arc<AtomicBool>,
    /// Prévient le garde-fou de la connexion que la session est finie : il
    /// coupera alors le socket après `linger_secs`.
    session_over: Arc<Notify>,
    guard: Option<Arc<SessionGuard>>,
    kill_rx: Option<watch::Receiver<bool>>,
    start_tx: Option<oneshot::Sender<Relay>>,
    channel: Option<ChannelId>,
    pty: Option<(String, u32, u32)>,
    input_tx: Option<mpsc::Sender<Input>>,
    splitter: Option<SharedSplitter>,
    recorder: Option<SharedRecorder>,
}

impl Conn {
    pub(crate) fn new(
        shared: Arc<Shared>,
        peer: Option<SocketAddr>,
        authed: Arc<AtomicBool>,
        session_over: Arc<Notify>,
    ) -> Self {
        Conn {
            shared,
            peer,
            authed,
            session_over,
            guard: None,
            kill_rx: None,
            start_tx: None,
            channel: None,
            pty: None,
            input_tx: None,
            splitter: None,
            recorder: None,
        }
    }

    /// Envoie les lignes au bus. Faux si le bus ne répond plus : la session ne
    /// doit alors pas continuer sans trace.
    async fn emit_lines(&self, lines: Vec<String>) -> bool {
        let Some(guard) = &self.guard else {
            return false;
        };
        for line in lines {
            if !guard.emit_input(line).await {
                return false;
            }
        }
        true
    }

    /// Rend ce qui a été tapé sans Entrée final.
    fn pending_line(&self) -> Vec<String> {
        let Some(splitter) = &self.splitter else {
            return Vec::new();
        };
        splitter
            .lock()
            .ok()
            .and_then(|mut s| s.finish())
            .into_iter()
            .collect()
    }

    /// Passe le relais au superviseur (shell interactif ou commande).
    async fn start(
        &mut self,
        channel: ChannelId,
        command: Option<Vec<u8>>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if Some(channel) != self.channel || self.input_tx.is_some() {
            return session.channel_failure(channel);
        }
        let Some(start_tx) = self.start_tx.take() else {
            return session.channel_failure(channel);
        };
        let Some(guard) = self.guard.clone() else {
            return session.channel_failure(channel);
        };

        let (cols, rows) = self
            .pty
            .as_ref()
            .map(|(_, c, r)| (*c, *r))
            .unwrap_or(DEFAULT_SIZE);
        let recorder = open_recorder(&self.shared, &guard.id, cols, rows);
        // Avec un terminal, la machine efface elle-même sur retour arrière :
        // la ligne journalisée reste ce qu'elle a lu.
        let splitter = Arc::new(Mutex::new(LineSplitter::new(
            self.shared.cfg.limits.max_line_bytes,
            self.pty.is_some(),
        )));
        let (tx, rx) = mpsc::channel(64);
        let relay = Relay {
            channel,
            command: command.clone(),
            pty: self.pty.clone(),
            rx,
            recorder: recorder.clone(),
            splitter: splitter.clone(),
        };
        if start_tx.send(relay).is_err() {
            // Le superviseur a déjà arrêté la session (ordre kill, délai).
            return session.channel_failure(channel);
        }
        self.input_tx = Some(tx);
        self.splitter = Some(splitter);
        self.recorder = recorder;
        session.channel_success(channel)?;

        if let Some(cmd) = &command {
            let text = String::from_utf8_lossy(cmd);
            let cut: String = text
                .chars()
                .take(self.shared.cfg.limits.max_line_bytes)
                .collect();
            let mut line = escape_control(&cut);
            if cut.len() < text.len() {
                line.push_str(TRUNCATED_MARK);
            }
            if !self.emit_lines(vec![line]).await {
                return Err(russh::Error::Disconnect);
            }
        }
        Ok(())
    }
}

fn open_recorder(shared: &Shared, id: &str, cols: u32, rows: u32) -> Option<SharedRecorder> {
    let path = shared.cfg.recording_dir.join(format!("{id}.cast"));
    let file = OpenOptions::new()
        .create_new(true)
        .append(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| eprintln!("gateway : enregistrement impossible : {e}"))
        .ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let recorder = Recorder::new(file, cols, rows, now, shared.cfg.limits.max_recording_bytes)
        .map_err(|e| eprintln!("gateway : {e}"))
        .ok()?;
    Some(Arc::new(Mutex::new(recorder)))
}

fn record(recorder: &Option<SharedRecorder>, direction: Direction, data: &[u8]) {
    if let Some(recorder) = recorder {
        if let Ok(mut r) = recorder.lock() {
            if let Err(e) = r.event(direction, data) {
                eprintln!("gateway : {e}");
            }
        }
    }
}

impl Handler for Conn {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        // Le mot de passe n'est comparé qu'ici : il n'est ni gardé ni journalisé.
        if self.guard.is_some()
            || self.shared.bus.is_closed()
            || !self.shared.accounts.check(user, password)
        {
            return Ok(reject_retry());
        }
        let Some(id) = self.shared.try_acquire() else {
            return Ok(reject_retry());
        };
        let kill_rx = self.shared.killers.register(&id);
        let guard = Arc::new(SessionGuard {
            shared: self.shared.clone(),
            id: id.clone(),
            reason: Mutex::new(CloseReason::Disconnect),
            finished: AtomicBool::new(false),
        });

        let source_pseudo = match self.peer {
            Some(addr) => self.shared.pseudo.pseudonymize(addr.ip()),
            None => "ip-inconnue".to_string(),
        };
        let username: String = user.chars().take(MAX_USERNAME_CHARS).collect();
        let opened = Message::SessionOpened(SessionOpened {
            source_pseudo,
            username: Hostile::new(escape_control(&username)),
            entry_node: self.shared.cfg.entry_node.clone(),
            mode: self.shared.cfg.mode,
        });
        // Sans bus, rien ne serait capturé : on refuse plutôt que de laisser
        // l'attaquant agir sans trace.
        if self
            .shared
            .bus
            .send(Envelope::new(&id, opened))
            .await
            .is_err()
        {
            return Ok(reject_retry());
        }
        self.guard = Some(guard);
        self.kill_rx = Some(kill_rx);
        Ok(Auth::Accept)
    }

    /// Dès l'authentification, la session a un superviseur : la place est
    /// prise, elle doit être rendue même si l'attaquant n'ouvre jamais de shell.
    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        self.authed.store(true, Ordering::Release);
        let (Some(guard), Some(kill_rx)) = (self.guard.clone(), self.kill_rx.take()) else {
            return Ok(());
        };
        let (start_tx, start_rx) = oneshot::channel();
        self.start_tx = Some(start_tx);
        tokio::spawn(supervise(
            self.shared.clone(),
            guard,
            session.handle(),
            kill_rx,
            start_rx,
            self.session_over.clone(),
        ));
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.guard.is_none() || self.channel.is_some() {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        self.channel = Some(channel.id());
        reply.accept().await;
        Ok(())
    }

    // Ni redirection de port, ni X11 : la gateway ne doit pas servir de rebond
    // vers un autre réseau. Ne rien répondre fermerait déjà la demande, on
    // refuse explicitement pour que ce soit visible dans le code.
    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host: &str,
        _port: u32,
        _originator: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if Some(channel) != self.channel {
            return session.channel_failure(channel);
        }
        // Le type de terminal vient de l'attaquant : on borne sa taille.
        let term: String = term.chars().take(64).collect();
        self.pty = Some((term, col_width.clamp(1, 1000), row_height.clamp(1, 1000)));
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.start(channel, None, session).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.start(channel, Some(data.to_vec()), session).await
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single: bool,
        _protocol: &str,
        _cookie: &str,
        _screen: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Tant qu'aucun shell n'est ouvert, rien n'est relayé ni capturé.
        let Some(splitter) = self.splitter.clone() else {
            return Ok(());
        };
        if self.input_tx.is_none() || Some(channel) != self.channel {
            return Ok(());
        }
        record(&self.recorder, Direction::Input, data);
        let lines = splitter
            .lock()
            .map(|mut s| s.push(data))
            .unwrap_or_default();
        if !self.emit_lines(lines).await {
            // Le bus ne répond plus : on ne relaie pas des frappes non capturées.
            return Err(russh::Error::Disconnect);
        }
        if let Some(tx) = &self.input_tx {
            // Le canal est borné : si web-01 est lent, l'attaquant est ralenti.
            let _ = tx.send(Input::Data(data.to_vec())).await;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if Some(channel) == self.channel {
            if let Some(tx) = &self.input_tx {
                let _ = tx
                    .send(Input::Resize(
                        col_width.clamp(1, 1000),
                        row_height.clamp(1, 1000),
                    ))
                    .await;
            }
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if Some(channel) == self.channel {
            // Une commande tapée sans Entrée ne doit pas disparaître du journal.
            let rest = self.pending_line();
            if !self.emit_lines(rest).await {
                return Err(russh::Error::Disconnect);
            }
            if let Some(tx) = &self.input_tx {
                let _ = tx.send(Input::Eof).await;
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if Some(channel) == self.channel {
            let rest = self.pending_line();
            let _ = self.emit_lines(rest).await;
            // Fermer l'envoi met fin à la tâche de relais.
            self.input_tx = None;
        }
        Ok(())
    }
}

/// Côté web-01 : la clé d'hôte doit être celle attendue, sinon aucun
/// identifiant n'est envoyé (un attaquant qui se placerait entre la gateway
/// et web-01 ne pourrait pas les récupérer).
struct BackendClient {
    expected: PublicKey,
}

impl client::Handler for BackendClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.key_data() == self.expected.key_data()
            }
            PublicKeyOrCertificate::Certificate(_) => false,
        })
    }
}

type BackendError = Box<dyn std::error::Error + Send + Sync>;

async fn connect_backend(
    shared: &Shared,
    command: Option<Vec<u8>>,
    pty: Option<(String, u32, u32)>,
) -> Result<(client::Handle<BackendClient>, Channel<client::Msg>), BackendError> {
    let backend = &shared.cfg.backend;
    let mut handle = client::connect(
        Arc::new(client::Config::default()),
        backend.addr.as_str(),
        BackendClient {
            expected: shared.backend_host_key.clone(),
        },
    )
    .await?;
    let auth = match &shared.backend_auth {
        BackendAuth::Password(pw) => handle.authenticate_password(&backend.user, pw).await?,
        BackendAuth::Key(key) => {
            let hash = handle.best_supported_rsa_hash().await?.flatten();
            handle
                .authenticate_publickey(
                    &backend.user,
                    PrivateKeyWithHashAlg::new(key.clone(), hash),
                )
                .await?
        }
    };
    if !auth.success() {
        return Err("authentification refusée par le backend".into());
    }
    let channel = handle.channel_open_session().await?;
    if let Some((term, cols, rows)) = pty {
        channel
            .request_pty(false, &term, cols, rows, 0, 0, &[])
            .await?;
    }
    match command {
        None => channel.request_shell(false).await?,
        Some(cmd) => channel.exec(false, cmd).await?,
    }
    Ok((handle, channel))
}

/// Attend que le signal passe à `true`. Un émetteur disparu n'est pas un
/// signal : on attend alors indéfiniment (les autres causes d'arrêt restent
/// actives). Le `let` relâche la référence au `watch` avant l'attente, sinon la
/// future ne serait pas `Send`.
async fn wait_true(rx: &mut watch::Receiver<bool>) {
    let fired = rx.wait_for(|v| *v).await.is_ok();
    if !fired {
        std::future::pending::<()>().await;
    }
}

/// Attend un arrêt forcé : ordre `kill`, bus perdu ou durée maximale.
async fn forced_stop(
    kill: &mut watch::Receiver<bool>,
    bus_closed: &mut watch::Receiver<bool>,
    deadline: Instant,
) -> CloseReason {
    tokio::select! {
        _ = wait_true(kill) => CloseReason::Killed,
        _ = wait_true(bus_closed) => CloseReason::Killed,
        _ = tokio::time::sleep_until(deadline) => CloseReason::Timeout,
    }
}

/// Une tâche par session authentifiée.
async fn supervise(
    shared: Arc<Shared>,
    guard: Arc<SessionGuard>,
    handle: russh::server::Handle,
    mut kill: watch::Receiver<bool>,
    mut start_rx: oneshot::Receiver<Relay>,
    session_over: Arc<Notify>,
) {
    let limits = shared.cfg.limits;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(limits.max_session_secs);
    let mut bus_closed = shared.bus.closed();

    // Phase 1 : attendre l'ouverture du shell, pas indéfiniment (sinon un
    // compte valide pourrait garder une place sans rien faire).
    let setup = tokio::time::sleep(Duration::from_secs(limits.setup_secs));
    let relay = tokio::select! {
        relay = &mut start_rx => relay.ok(),
        reason = forced_stop(&mut kill, &mut bus_closed, deadline) => {
            return end(&guard, &handle, None, reason, &session_over).await;
        }
        _ = setup => {
            return end(&guard, &handle, None, CloseReason::Timeout, &session_over).await;
        }
    };
    let Some(relay) = relay else {
        // La connexion a disparu sans ouvrir de shell.
        return end(
            &guard,
            &handle,
            None,
            CloseReason::Disconnect,
            &session_over,
        )
        .await;
    };
    let channel = relay.channel;
    let recorder = relay.recorder.clone();
    let splitter = relay.splitter.clone();

    // Phase 2 : le relais est une future que l'on peut annuler.
    let activity = Arc::new(AtomicU64::new(0));
    let idle = Duration::from_secs(limits.idle_secs);
    // `Box::pin` : `drop(run)` détruit vraiment la future (connexion vers
    // web-01 comprise), ce que ne ferait pas un simple `tokio::pin!`.
    let mut run = Box::pin(relay_loop(
        &shared,
        &handle,
        relay,
        started,
        activity.clone(),
    ));
    let reason = loop {
        let last = started + Duration::from_millis(activity.load(Ordering::Relaxed));
        tokio::select! {
            reason = &mut run => break reason,
            reason = forced_stop(&mut kill, &mut bus_closed, deadline) => break reason,
            _ = tokio::time::sleep_until(last + idle) => {
                let last = started + Duration::from_millis(activity.load(Ordering::Relaxed));
                if Instant::now() >= last + idle {
                    break CloseReason::Timeout;
                }
            }
        }
    };
    // Annule le relais s'il tourne encore (écriture bloquée, par exemple).
    drop(run);

    // Dernière ligne tapée sans Entrée.
    // (Le verrou est relâché avant l'envoi : `let` sépare les deux.)
    let rest = splitter.lock().ok().and_then(|mut s| s.finish());
    if let Some(line) = rest {
        let _ = timeout(CLEANUP_TIMEOUT, guard.emit_input(line)).await;
    }
    end(
        &guard,
        &handle,
        Some((channel, recorder)),
        reason,
        &session_over,
    )
    .await;
}

/// Fin de session : le message de fin part d'abord, avant toute écriture vers
/// le client (qui pourrait bloquer).
async fn end(
    guard: &SessionGuard,
    handle: &russh::server::Handle,
    channel: Option<(ChannelId, Option<SharedRecorder>)>,
    reason: CloseReason,
    session_over: &Notify,
) {
    guard.set_reason(reason);
    if let Some((_, Some(recorder))) = &channel {
        if let Ok(mut r) = recorder.lock() {
            let _ = r.flush();
        }
    }
    guard.finish().await;
    if let Some((channel, _)) = channel {
        let _ = timeout(CLEANUP_TIMEOUT, handle.close(channel)).await;
    }
    // Le socket sera coupé `linger_secs` après ce signal, quoi que fasse le
    // client : on ne compte pas sur `russh` pour cela, car si la gateway est
    // bloquée en écriture vers un client qui ne lit plus, ou si le client
    // ignore le message de déconnexion, la connexion (et sa place) resterait
    // ouverte. Le délai laisse arriver la sortie d'une commande qui se termine.
    session_over.notify_one();
    // Un arrêt forcé (kill, durée maximale) coupe aussi tout de suite, proprement.
    if reason != CloseReason::Disconnect {
        let _ = timeout(
            CLEANUP_TIMEOUT,
            handle.disconnect(Disconnect::ByApplication, String::new(), String::new()),
        )
        .await;
    }
}

/// Copie les octets dans les deux sens jusqu'à la fin du shell ou de l'entrée.
async fn relay_loop(
    shared: &Shared,
    handle: &russh::server::Handle,
    relay: Relay,
    started: Instant,
    activity: Arc<AtomicU64>,
) -> CloseReason {
    let Relay {
        channel,
        command,
        pty,
        mut rx,
        recorder,
        ..
    } = relay;
    let limits = shared.cfg.limits;
    let touch = || activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);

    let connected = timeout(
        Duration::from_secs(limits.backend_connect_secs),
        connect_backend(shared, command, pty),
    )
    .await;
    let (_backend, mut backend_channel) = match connected {
        Ok(Ok(pair)) => pair,
        other => {
            match other {
                Ok(Err(e)) => eprintln!("gateway : backend injoignable : {e}"),
                _ => eprintln!("gateway : backend trop lent"),
            }
            let _ = handle
                .data(channel, b"Connection closed\r\n".to_vec())
                .await;
            return CloseReason::Disconnect;
        }
    };

    loop {
        tokio::select! {
            msg = backend_channel.wait() => match msg {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    record(&recorder, Direction::Output, &data);
                    touch();
                    if handle.data(channel, data).await.is_err() {
                        break;
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    let _ = handle.exit_status_request(channel, exit_status).await;
                }
                Some(ChannelMsg::Eof) => {
                    let _ = handle.eof(channel).await;
                }
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            },
            input = rx.recv() => match input {
                Some(Input::Data(bytes)) => {
                    touch();
                    if backend_channel.data_bytes(bytes).await.is_err() {
                        break;
                    }
                }
                Some(Input::Resize(cols, rows)) => {
                    let _ = backend_channel.window_change(cols, rows, 0, 0).await;
                }
                Some(Input::Eof) => {
                    let _ = backend_channel.eof().await;
                }
                None => break,
            },
        }
    }
    CloseReason::Disconnect
}
