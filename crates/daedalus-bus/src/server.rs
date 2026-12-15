//! Écoute sur le socket Unix et identifie chaque composant par son compte
//! Linux (`SO_PEERCRED`), jamais par un champ du message.

use std::collections::HashMap;
use std::io;
use std::path::Path;

use serde::Deserialize;
use tokio::net::UnixListener;

use crate::bus::Bus;
use crate::policy::Component;

/// Association compte Linux (UID) → composant, lue au démarrage.
///
/// ```toml
/// [accounts]
/// 1001 = "gateway"
/// 1002 = "proxy"
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accounts(HashMap<u32, Component>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    accounts: HashMap<String, Component>,
}

impl Accounts {
    pub fn parse(text: &str) -> Result<Self, String> {
        let file: ConfigFile = toml::from_str(text).map_err(|e| e.to_string())?;
        let mut map = HashMap::new();
        for (uid, component) in file.accounts {
            let uid: u32 = uid.parse().map_err(|_| format!("UID invalide : {uid}"))?;
            map.insert(uid, component);
        }
        Ok(Accounts(map))
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("lecture de {} : {e}", path.display()))?;
        Self::parse(&text)
    }

    pub fn get(&self, uid: u32) -> Option<Component> {
        self.0.get(&uid).copied()
    }
}

impl FromIterator<(u32, Component)> for Accounts {
    fn from_iter<I: IntoIterator<Item = (u32, Component)>>(iter: I) -> Self {
        Accounts(iter.into_iter().collect())
    }
}

/// Accepte les connexions et les branche sur le bus. Un compte inconnu est
/// refusé et journalisé.
pub async fn serve(listener: UnixListener, accounts: Accounts, bus: Bus) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let uid = stream.peer_cred().ok().map(|c| c.uid());
        match uid.and_then(|uid| accounts.get(uid)) {
            Some(component) => bus.attach(component, stream).await?,
            None => {
                drop(stream);
                bus.unknown_peer(uid).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_accounts() {
        let a = Accounts::parse("[accounts]\n1001 = \"gateway\"\n\"1002\" = \"agent\"\n").unwrap();
        assert_eq!(a.get(1001), Some(Component::Gateway));
        assert_eq!(a.get(1002), Some(Component::Agent));
        assert_eq!(a.get(0), None);
    }

    #[test]
    fn rejects_unknown_component_and_bad_uid() {
        assert!(Accounts::parse("[accounts]\n1001 = \"root\"\n").is_err());
        assert!(Accounts::parse("[accounts]\nalice = \"gateway\"\n").is_err());
        assert!(Accounts::parse("[accounts]\n[extra]\n").is_err());
    }
}
