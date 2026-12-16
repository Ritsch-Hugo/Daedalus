//! Une connexion de l'attaquant : authentification, relais vers web-01,
//! capture des frappes.

use std::fs::{File, OpenOptions};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use daedalus_capture::{escape_control, Direction, LineSplitter, Recorder, TRUNCATED_MARK};
use daedalus_types::{
    CloseReason, Envelope, Hostile, Message, SessionClosed, SessionInput, SessionOpened,
};
use russh::client;
use russh::keys::PrivateKeyWithHashAlg;
use russh::server::{Auth, Handler, Msg, Session};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Disconnect, MethodKind, MethodSet, Pty,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::server::{BackendAuth, Shared};

/// Nom d'utilisateur gardé pour le bus : l'attaquant le choisit.
const MAX_USERNAME_CHARS: usize = 64;
/// Terminal par défaut si l'attaquant n'en demande pas.
const DEFAULT_SIZE: (u32, u32) = (80, 24);

type SharedRecorder = Arc<Mutex<Recorder<File>>>;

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
            let _ = self.shared.bus.send(envelope).await;
        }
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

/// Un gestionnaire par connexion TCP (créé par `Listener::new_client`).
pub struct Conn {
    shared: Arc<Shared>,
    peer: Option<SocketAddr>,
    guard: Option<Arc<SessionGuard>>,
    kill_rx: Option<oneshot::Receiver<()>>,
    channel: Option<ChannelId>,
    pty: Option<(String, u32, u32)>,
    input_tx: Option<mpsc::Sender<Input>>,
    splitter: LineSplitter,
    recorder: Option<SharedRecorder>,
}

impl Conn {
    pub(crate) fn new(shared: Arc<Shared>, peer: Option<SocketAddr>) -> Self {
        let splitter = LineSplitter::new(shared.cfg.limits.max_line_bytes);
        Conn {
            shared,
            peer,
            guard: None,
            kill_rx: None,
            channel: None,
            pty: None,
            input_tx: None,
            splitter,
            recorder: None,
        }
    }

    async fn emit_input_line(&self, line: String) {
        let Some(guard) = &self.guard else { return };
        let message = Message::SessionInput(SessionInput {
            node: self.shared.cfg.entry_node.clone(),
            line: Hostile::new(line),
        });
        let _ = self
            .shared
            .bus
            .send(Envelope::new(&guard.id, message))
            .await;
    }

    /// Lance le relais vers web-01 (shell interactif ou commande).
    async fn start(
        &mut self,
        channel: ChannelId,
        command: Option<Vec<u8>>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let (Some(guard), Some(kill_rx)) = (self.guard.clone(), self.kill_rx.take()) else {
            return session.channel_failure(channel);
        };
        if Some(channel) != self.channel || self.input_tx.is_some() {
            self.kill_rx = Some(kill_rx);
            return session.channel_failure(channel);
        }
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
            self.emit_input_line(line).await;
        }

        let (cols, rows) = self
            .pty
            .as_ref()
            .map(|(_, c, r)| (*c, *r))
            .unwrap_or(DEFAULT_SIZE);
        self.recorder = open_recorder(&self.shared, &guard.id, cols, rows);

        let (tx, rx) = mpsc::channel(64);
        self.input_tx = Some(tx);
        tokio::spawn(relay(Relay {
            shared: self.shared.clone(),
            guard,
            handle: session.handle(),
            channel,
            command,
            pty: self.pty.clone(),
            rx,
            kill_rx,
            recorder: self.recorder.clone(),
        }));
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
        if self.guard.is_some() || !self.shared.accounts.check(user, password) {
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
            return Ok(Auth::reject());
        }
        self.guard = Some(guard);
        self.kill_rx = Some(kill_rx);
        Ok(Auth::Accept)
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
        if Some(channel) != self.channel {
            return Ok(());
        }
        record(&self.recorder, Direction::Input, data);
        for line in self.splitter.push(data) {
            self.emit_input_line(line).await;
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
            // Fermer l'envoi met fin à la tâche de relais.
            self.input_tx = None;
        }
        Ok(())
    }
}

struct Relay {
    shared: Arc<Shared>,
    guard: Arc<SessionGuard>,
    handle: russh::server::Handle,
    channel: ChannelId,
    command: Option<Vec<u8>>,
    pty: Option<(String, u32, u32)>,
    rx: mpsc::Receiver<Input>,
    kill_rx: oneshot::Receiver<()>,
    recorder: Option<SharedRecorder>,
}

/// Côté web-01 : on ne vérifie pas la clé d'hôte, car le réseau entre la
/// gateway et web-01 est interne et isolé. À durcir (clé épinglée) si ce
/// réseau n'est plus de confiance.
struct BackendClient;

impl client::Handler for BackendClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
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
        BackendClient,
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

async fn relay(r: Relay) {
    let Relay {
        shared,
        guard,
        handle,
        channel,
        command,
        pty,
        mut rx,
        mut kill_rx,
        recorder,
    } = r;
    let limits = shared.cfg.limits;
    let idle = Duration::from_secs(limits.idle_secs);

    let connected = tokio::time::timeout(
        Duration::from_secs(limits.backend_connect_secs),
        connect_backend(&shared, command, pty),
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
            let _ = handle.close(channel).await;
            guard.finish().await;
            return;
        }
    };

    let deadline = Instant::now() + Duration::from_secs(limits.max_session_secs);
    let idle_timer = tokio::time::sleep(idle);
    tokio::pin!(idle_timer);
    let mut reason = CloseReason::Disconnect;

    loop {
        tokio::select! {
            msg = backend_channel.wait() => match msg {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    record(&recorder, Direction::Output, &data);
                    idle_timer.as_mut().reset(Instant::now() + idle);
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
                    idle_timer.as_mut().reset(Instant::now() + idle);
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
            _ = &mut kill_rx => {
                reason = CloseReason::Killed;
                break;
            }
            _ = tokio::time::sleep_until(deadline) => {
                reason = CloseReason::Timeout;
                break;
            }
            _ = &mut idle_timer => {
                reason = CloseReason::Timeout;
                break;
            }
        }
    }

    guard.set_reason(reason);
    if let Some(recorder) = &recorder {
        if let Ok(mut r) = recorder.lock() {
            let _ = r.flush();
        }
    }
    let _ = handle.close(channel).await;
    guard.finish().await;
    // Fin normale : pas de `disconnect`, il peut jeter les données encore en
    // attente d'envoi (la sortie d'une commande). Le client ferme la connexion,
    // et la place de session est déjà libérée. Un arrêt forcé (kill, durée
    // maximale) coupe tout de suite.
    if reason != CloseReason::Disconnect {
        let _ = handle
            .disconnect(Disconnect::ByApplication, String::new(), String::new())
            .await;
    }
}
