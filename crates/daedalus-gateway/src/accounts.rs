//! Comptes acceptés à l'entrée (règle d'authentification de web-01).
//!
//! Fichier texte, une ligne `utilisateur:mot_de_passe`. Les lignes vides et
//! celles qui commencent par `#` sont ignorées. Le fichier est lu à
//! l'exécution et jamais versionné : ce sont des faux identifiants plantés.

use std::path::Path;

pub struct Accounts {
    entries: Vec<(String, String)>,
}

// Pas de `derive(Debug)` : il afficherait les mots de passe.
impl std::fmt::Debug for Accounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Accounts({} comptes)", self.entries.len())
    }
}

impl Accounts {
    pub fn load(path: impl AsRef<Path>) -> std::io::Result<Self> {
        Ok(Self::parse(&std::fs::read_to_string(path)?))
    }

    pub fn parse(text: &str) -> Self {
        let entries = text
            .lines()
            .map(str::trim_end)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| l.split_once(':'))
            .map(|(u, p)| (u.to_string(), p.to_string()))
            .collect();
        Self { entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Vrai si le couple existe. La comparaison ne s'arrête pas au premier
    /// octet différent, pour ne pas révéler la longueur du préfixe commun.
    pub fn check(&self, user: &str, password: &str) -> bool {
        let mut ok = false;
        for (u, p) in &self.entries {
            ok |= ct_eq(u.as_bytes(), user.as_bytes()) & ct_eq(p.as_bytes(), password.as_bytes());
        }
        ok
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_listed_pairs() {
        let a = Accounts::parse("# commentaire\n\nadmin:pw1\nroot:pw:avec:deux-points\n");
        assert_eq!(a.len(), 2);
        assert!(a.check("admin", "pw1"));
        assert!(a.check("root", "pw:avec:deux-points"));
        assert!(!a.check("admin", "pw2"));
        assert!(!a.check("ADMIN", "pw1"));
        assert!(!a.check("admin", ""));
        assert!(!a.check("", ""));
    }

    #[test]
    fn lines_without_colon_are_ignored() {
        assert!(Accounts::parse("pasdedeuxpoints\n").is_empty());
    }

    #[test]
    fn debug_hides_passwords() {
        let a = Accounts::parse("admin:secret\n");
        assert!(!format!("{a:?}").contains("secret"));
    }
}
