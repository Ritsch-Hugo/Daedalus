//! Configuration de la gateway (fichier TOML). Aucun secret dedans : le sel,
//! les comptes d'entrée et les identifiants du backend sont des chemins vers
//! des fichiers lus à l'exécution, jamais versionnés.

use std::fmt;
use std::path::{Path, PathBuf};

use daedalus_types::Mode;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Adresse d'écoute côté public, par exemple `0.0.0.0:2222`.
    pub listen: String,
    /// Clé d'hôte SSH de la gateway (`ssh-keygen -t ed25519 -N ''`).
    pub host_key_file: PathBuf,
    /// Socket Unix du bus.
    pub bus_socket: PathBuf,
    /// Sel de pseudonymisation de l'adresse source.
    pub salt_file: PathBuf,
    /// Comptes acceptés à l'entrée, une ligne `utilisateur:mot_de_passe`.
    pub accounts_file: PathBuf,
    /// Dossier des enregistrements asciicast (un fichier par session).
    pub recording_dir: PathBuf,
    /// Nom de la machine d'entrée dans le registre (`web-01`).
    pub entry_node: String,
    /// Mode de la session, jamais visible de l'attaquant.
    pub mode: Mode,
    pub backend: Backend,
    #[serde(default)]
    pub limits: Limits,
}

/// La machine derrière la gateway (web-01).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backend {
    pub addr: String,
    pub user: String,
    /// Clé publique d'hôte attendue de web-01 (fichier `.pub`). Si la clé
    /// reçue est autre, la gateway n'envoie aucun identifiant.
    pub host_public_key_file: PathBuf,
    /// Mot de passe du compte backend (fichier). Exclusif avec `key_file`.
    pub password_file: Option<PathBuf>,
    /// Clé privée du compte backend. Exclusif avec `password_file`.
    pub key_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Connexions TCP simultanées, authentifiées ou non.
    pub max_connections: usize,
    /// Connexions simultanées depuis une même adresse (IPv6 : un même /64).
    pub max_connections_per_ip: usize,
    /// Délai pour s'authentifier : au-delà, le socket est coupé.
    pub login_grace_secs: u64,
    /// Après la fin d'une session, délai laissé au client pour recevoir la fin
    /// de la sortie avant de couper sa connexion.
    pub linger_secs: u64,
    pub max_sessions: usize,
    pub max_session_secs: u64,
    pub idle_secs: u64,
    pub max_recording_bytes: u64,
    pub max_line_bytes: usize,
    pub max_auth_attempts: usize,
    pub backend_connect_secs: u64,
    /// Délai pour ouvrir un shell ou une commande après l'authentification.
    pub setup_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: 200,
            max_connections_per_ip: 5,
            login_grace_secs: 30,
            linger_secs: 5,
            max_sessions: 20,
            max_session_secs: 3600,
            idle_secs: 600,
            max_recording_bytes: 10 * 1024 * 1024,
            // Le bus refuse plus de 64 Kio par message : on reste bien en dessous.
            max_line_bytes: 4096,
            max_auth_attempts: 3,
            backend_connect_secs: 10,
            setup_secs: 30,
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Read(std::io::Error),
    Parse(toml::de::Error),
    Invalid(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Read(e) => write!(f, "lecture de la configuration : {e}"),
            ConfigError::Parse(e) => write!(f, "configuration invalide : {e}"),
            ConfigError::Invalid(why) => write!(f, "configuration invalide : {why}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(ConfigError::Read)?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let cfg: Config = toml::from_str(text).map_err(ConfigError::Parse)?;
        cfg.check()?;
        Ok(cfg)
    }

    fn check(&self) -> Result<(), ConfigError> {
        let b = &self.backend;
        if b.password_file.is_some() == b.key_file.is_some() {
            return Err(ConfigError::Invalid(
                "backend : donner exactement un de password_file ou key_file",
            ));
        }
        let l = &self.limits;
        if l.max_connections == 0
            || l.max_connections_per_ip == 0
            || l.login_grace_secs == 0
            || l.linger_secs == 0
            || l.max_sessions == 0
            || l.max_session_secs == 0
            || l.idle_secs == 0
            || l.max_line_bytes == 0
            || l.max_auth_attempts == 0
            || l.backend_connect_secs == 0
            || l.setup_secs == 0
        {
            return Err(ConfigError::Invalid(
                "limits : aucune limite ne peut valoir 0",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
listen = "127.0.0.1:2222"
host_key_file = "host_key"
bus_socket = "/run/daedalus/bus.sock"
salt_file = "salt"
accounts_file = "accounts"
recording_dir = "rec"
entry_node = "web-01"
mode = "rules"
[backend]
addr = "10.0.0.2:22"
user = "root"
host_public_key_file = "web-01.pub"
password_file = "backend_pw"
"#;

    #[test]
    fn parses_a_valid_file_with_default_limits() {
        let cfg = Config::parse(BASE).unwrap();
        assert_eq!(cfg.entry_node, "web-01");
        assert_eq!(cfg.limits.max_sessions, 20);
    }

    #[test]
    fn unknown_field_is_refused() {
        let text = format!("{BASE}\nmot_de_passe = \"x\"\n");
        assert!(matches!(Config::parse(&text), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn backend_needs_exactly_one_credential() {
        let both = BASE.replace(
            "password_file = \"backend_pw\"",
            "password_file = \"a\"\nkey_file = \"b\"",
        );
        assert!(matches!(Config::parse(&both), Err(ConfigError::Invalid(_))));
        let none = BASE.replace("password_file = \"backend_pw\"", "");
        assert!(matches!(Config::parse(&none), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn zero_limit_is_refused() {
        let text = format!("{BASE}\n[limits]\nmax_sessions = 0\n");
        assert!(matches!(Config::parse(&text), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn unknown_mode_is_refused() {
        let text = BASE.replace("\"rules\"", "\"secret\"");
        assert!(matches!(Config::parse(&text), Err(ConfigError::Parse(_))));
    }
}
