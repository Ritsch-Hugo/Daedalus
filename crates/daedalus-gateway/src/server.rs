//! État partagé et boucle d'écoute de la gateway.

use std::fmt;
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use daedalus_capture::{Pseudonymizer, SaltError};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Config as SshConfig, Server};
use russh::{MethodKind, MethodSet};
use tokio::net::TcpListener;

use crate::accounts::Accounts;
use crate::busio::{BusHandle, Killers};
use crate::config::Config;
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
        Ok(Arc::new(Shared {
            cfg,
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

struct Listener {
    shared: Arc<Shared>,
}

impl Server for Listener {
    type Handler = Conn;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Conn {
        Conn::new(self.shared.clone(), peer)
    }

    fn handle_session_error(&mut self, error: russh::Error) {
        // Le texte d'erreur de russh vient du protocole, pas de la saisie de
        // l'attaquant, mais on reste sobre.
        eprintln!("gateway : erreur de session : {error}");
    }
}

/// Accepte les connexions SSH sur `listener` jusqu'à une erreur.
pub async fn serve(shared: Arc<Shared>, listener: TcpListener) -> std::io::Result<()> {
    let config = Arc::new(shared.ssh_config());
    let mut server = Listener { shared };
    server.run_on_socket(config, &listener).await
}
