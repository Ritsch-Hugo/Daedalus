//! État partagé et boucle d'écoute de la gateway.

use std::fmt;
use std::net::{Shutdown, SocketAddr};
use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use daedalus_capture::{Pseudonymizer, SaltError};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{run_stream, Config as SshConfig};
use russh::{MethodKind, MethodSet};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};

use crate::accounts::Accounts;
use crate::busio::{BusHandle, Killers};
use crate::config::{Config, Limits};
use crate::limiter::{Admission, ConnLimiter};
use crate::session::Conn;

/// Identifiants du compte de la gateway sur web-01.
pub(crate) enum BackendAuth {
    Password(String),
    Key(Arc<PrivateKey>),
}

#[derive(Debug)]
pub enum StartError {
    Io(&'static str, std::io::Error),
    Salt(SaltError),
    Key(&'static str, russh::keys::Error),
    NoAccounts,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Io(what, e) => write!(f, "{what} : {e}"),
            StartError::Salt(e) => write!(f, "{e}"),
            StartError::Key(what, e) => write!(f, "{what} : {e}"),
            StartError::NoAccounts => write!(f, "le fichier de comptes ne contient aucun compte"),
        }
    }
}

impl std::error::Error for StartError {}

/// Tout ce que partagent les connexions.
pub struct Shared {
    pub(crate) cfg: Config,
    pub(crate) accounts: Accounts,
    pub(crate) pseudo: Pseudonymizer,
    pub(crate) bus: BusHandle,
    pub(crate) killers: Arc<Killers>,
    pub(crate) backend_auth: BackendAuth,
    pub(crate) backend_host_key: PublicKey,
    limiter: Arc<ConnLimiter>,
    host_key: PrivateKey,
    active: AtomicUsize,
    next_id: AtomicU64,
    epoch_ms: u128,
}

impl Shared {
    /// Lit les fichiers de la configuration et se connecte au bus.
    pub async fn new(cfg: Config) -> Result<Arc<Self>, StartError> {
        let pseudo = Pseudonymizer::from_file(&cfg.salt_file).map_err(StartError::Salt)?;
        let accounts = Accounts::load(&cfg.accounts_file)
            .map_err(|e| StartError::Io("lecture du fichier de comptes", e))?;
        if accounts.is_empty() {
            return Err(StartError::NoAccounts);
        }
        let host_key = russh::keys::load_secret_key(&cfg.host_key_file, None)
            .map_err(|e| StartError::Key("clé d'hôte", e))?;
        let backend_host_key = russh::keys::load_public_key(&cfg.backend.host_public_key_file)
            .map_err(|e| StartError::Key("clé d'hôte de web-01", e))?;
        let backend_auth = match (&cfg.backend.password_file, &cfg.backend.key_file) {
            (Some(path), None) => {
                let text = std::fs::read_to_string(path)
                    .map_err(|e| StartError::Io("mot de passe du backend", e))?;
                BackendAuth::Password(text.trim_end_matches(['\n', '\r']).to_string())
            }
            (None, Some(path)) => BackendAuth::Key(Arc::new(
                russh::keys::load_secret_key(path, None)
                    .map_err(|e| StartError::Key("clé du backend", e))?,
            )),
            // Refusé par `Config::check`.
            _ => unreachable!("configuration du backend déjà validée"),
        };
        // 0700 : seuls les identifiants de session (noms de fichiers) restent
        // invisibles aux autres comptes de la machine.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cfg.recording_dir)
            .map_err(|e| StartError::Io("dossier des enregistrements", e))?;
        let killers = Arc::new(Killers::default());
        let bus = BusHandle::connect(&cfg.bus_socket, killers.clone())
            .await
            .map_err(|e| StartError::Io("connexion au bus", e))?;
        let epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let limiter = ConnLimiter::new(
            cfg.limits.max_connections,
            cfg.limits.max_connections_per_ip,
        );
        Ok(Arc::new(Shared {
            cfg,
            limiter,
            accounts,
            pseudo,
            bus,
            killers,
            backend_auth,
            backend_host_key,
            host_key,
            active: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            epoch_ms,
        }))
    }

    /// Réserve une place de session. `None` si la limite est atteinte.
    pub(crate) fn try_acquire(&self) -> Option<String> {
        let max = self.cfg.limits.max_sessions;
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current >= max {
                return None;
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(seen) => current = seen,
            }
        }
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        Some(format!("s-{:x}-{n}", self.epoch_ms))
    }

    pub(crate) fn release(&self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }

    fn ssh_config(&self) -> SshConfig {
        let limits = &self.cfg.limits;
        SshConfig {
            keys: vec![self.host_key.clone()],
            // Seul le mot de passe : pas de clé publique ni d'interactif.
            methods: MethodSet::from(&[MethodKind::Password][..]),
            max_auth_attempts: limits.max_auth_attempts,
            auth_rejection_time: Duration::from_secs(1),
            inactivity_timeout: Some(Duration::from_secs(limits.idle_secs)),
            ..Default::default()
        }
    }
}

/// Accepte les connexions TCP et les confie à russh, à condition qu'elles
/// passent les limites. Une connexion refusée est fermée sans rien lire.
pub async fn serve(shared: Arc<Shared>, listener: TcpListener) -> std::io::Result<()> {
    let config = Arc::new(shared.ssh_config());
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // Par exemple trop de fichiers ouverts : on attend plutôt que
                // de tourner à vide.
                eprintln!("gateway : accept : {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(admission) = shared.limiter.admit(peer.ip()) else {
            drop(stream);
            continue;
        };
        tokio::spawn(connection(
            shared.clone(),
            config.clone(),
            stream,
            peer,
            admission,
        ));
    }
}

/// Une connexion, de l'acceptation à la fin. `admission` est rendue à la fin.
async fn connection(
    shared: Arc<Shared>,
    config: Arc<SshConfig>,
    stream: TcpStream,
    peer: SocketAddr,
    _admission: Admission,
) {
    // Un double du socket, pour pouvoir le couper depuis l'extérieur de russh :
    // `shutdown` agit sur le socket lui-même, donc sur tous ses doubles.
    let Ok(std_stream) = stream.into_std() else {
        return;
    };
    let Ok(killer) = std_stream.try_clone() else {
        return;
    };
    let Ok(stream) = TcpStream::from_std(std_stream) else {
        return;
    };

    let authed = Arc::new(AtomicBool::new(false));
    let session_over = Arc::new(Notify::new());
    let (done_tx, done_rx) = oneshot::channel::<()>();
    tokio::spawn(login_watchdog(
        killer,
        authed.clone(),
        session_over.clone(),
        shared.cfg.limits,
        done_rx,
    ));

    let conn = Conn::new(shared, Some(peer), authed, session_over);
    match run_stream(config, stream, conn).await {
        Ok(running) => {
            if let Err(e) = running.await {
                eprintln!("gateway : erreur de session : {e}");
            }
        }
        Err(e) => eprintln!("gateway : connexion refusée : {e}"),
    }
    drop(done_tx);
}

/// Garde-fou sur la durée de vie d'une connexion, quoi que fasse le client.
/// Il agit sur le socket lui-même, pas sur russh :
/// - non authentifiée après `login_grace_secs` : coupée (même si elle n'envoie
///   rien, ou envoie goutte à goutte) ;
/// - session finie : coupée `linger_secs` plus tard, même si le client ignore
///   la déconnexion ou ne lit plus ;
/// - authentifiée : coupée au plus tard après la durée maximale d'une session
///   plus le délai de maintien et une marge, si le superviseur n'a pas fini.
async fn login_watchdog(
    killer: std::net::TcpStream,
    authed: Arc<AtomicBool>,
    session_over: Arc<Notify>,
    limits: Limits,
    mut done: oneshot::Receiver<()>,
) {
    let grace = Duration::from_secs(limits.login_grace_secs);
    let linger = Duration::from_secs(limits.linger_secs);
    tokio::select! {
        _ = tokio::time::sleep(grace) => {
            if !authed.load(Ordering::Acquire) {
                let _ = killer.shutdown(Shutdown::Both);
                return;
            }
        }
        // La connexion s'est terminée avant : on rend le descripteur tout de suite.
        _ = &mut done => return,
        // Une session peut finir avant le délai (connexion très courte).
        _ = session_over.notified() => {
            tokio::select! {
                _ = tokio::time::sleep(linger) => { let _ = killer.shutdown(Shutdown::Both); }
                _ = &mut done => {}
            }
            return;
        }
    }
    let ceiling = Duration::from_secs(limits.max_session_secs + limits.linger_secs + 30);
    tokio::select! {
        _ = session_over.notified() => {
            tokio::select! {
                _ = tokio::time::sleep(linger) => { let _ = killer.shutdown(Shutdown::Both); }
                _ = &mut done => {}
            }
        }
        _ = tokio::time::sleep(ceiling) => {
            let _ = killer.shutdown(Shutdown::Both);
        }
        _ = &mut done => {}
    }
}
