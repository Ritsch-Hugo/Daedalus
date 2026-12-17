//! Pseudonymisation de l'adresse source (`session_opened.source_pseudo`).
//!
//! HMAC-SHA256 avec un sel secret, et non un simple hachage : l'espace IPv4
//! tient en 2^32 valeurs, un hachage sans secret se casse en quelques minutes.
//! Le sel est lu à l'exécution depuis un fichier, jamais versionné.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Taille minimale du sel : en dessous, le fichier est probablement une erreur.
pub const MIN_SALT_BYTES: usize = 16;

/// Octets du condensat gardés (64 bits : assez pour distinguer des attaquants).
const KEPT_BYTES: usize = 8;

#[derive(Debug)]
pub enum SaltError {
    /// Le fichier du sel n'a pas pu être lu.
    Read(io::Error),
    /// Sel trop court (taille reçue).
    TooShort(usize),
}

impl fmt::Display for SaltError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SaltError::Read(e) => write!(f, "lecture du sel impossible : {e}"),
            SaltError::TooShort(n) => {
                write!(f, "sel trop court : {n} octets (minimum {MIN_SALT_BYTES})")
            }
        }
    }
}

impl std::error::Error for SaltError {}

/// Transforme une adresse IP en identifiant stable mais non réversible.
///
/// Même sel et même adresse donnent le même résultat (on peut reconnaître un
/// attaquant qui revient), sans que l'adresse apparaisse nulle part.
pub struct Pseudonymizer {
    salt: Vec<u8>,
}

// `Debug` écrit à la main : un `derive` afficherait le sel dans les logs.
impl fmt::Debug for Pseudonymizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pseudonymizer { salt: <masqué> }")
    }
}

impl Pseudonymizer {
    pub fn new(salt: Vec<u8>) -> Result<Self, SaltError> {
        if salt.len() < MIN_SALT_BYTES {
            return Err(SaltError::TooShort(salt.len()));
        }
        Ok(Self { salt })
    }

    /// Lit le sel dans un fichier. Les fins de ligne finales sont ignorées.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SaltError> {
        let mut salt = std::fs::read(path).map_err(SaltError::Read)?;
        while matches!(salt.last(), Some(b'\n' | b'\r')) {
            salt.pop();
        }
        Self::new(salt)
    }

    /// Identifiant de la forme `ip-` suivi de 16 caractères hexadécimaux.
    pub fn pseudonymize(&self, ip: IpAddr) -> String {
        // Une adresse IPv6 « mappée » (::ffff:a.b.c.d) vaut l'IPv4 : même attaquant.
        let ip = ip.to_canonical();
        let mut mac = match Hmac::<Sha256>::new_from_slice(&self.salt) {
            Ok(mac) => mac,
            // HMAC accepte toute longueur de clé : branche inatteignable en pratique.
            Err(_) => return "ip-invalide".to_string(),
        };
        // Un octet de version devant l'adresse : pas d'ambiguïté entre v4 et v6.
        match ip {
            IpAddr::V4(v4) => {
                mac.update(&[4]);
                mac.update(&v4.octets());
            }
            IpAddr::V6(v6) => {
                mac.update(&[6]);
                mac.update(&v6.octets());
            }
        }
        let digest = mac.finalize().into_bytes();
        let mut out = String::from("ip-");
        for byte in digest.iter().take(KEPT_BYTES) {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn salt(byte: u8) -> Pseudonymizer {
        Pseudonymizer::new(vec![byte; 32]).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn same_input_gives_same_output() {
        let p = salt(1);
        assert_eq!(
            p.pseudonymize(ip("203.0.113.7")),
            p.pseudonymize(ip("203.0.113.7"))
        );
    }

    #[test]
    fn different_addresses_differ() {
        let p = salt(1);
        assert_ne!(
            p.pseudonymize(ip("203.0.113.7")),
            p.pseudonymize(ip("203.0.113.8"))
        );
    }

    #[test]
    fn different_salts_differ() {
        assert_ne!(
            salt(1).pseudonymize(ip("203.0.113.7")),
            salt(2).pseudonymize(ip("203.0.113.7"))
        );
    }

    #[test]
    fn output_has_fixed_shape_and_hides_the_address() {
        let out = salt(1).pseudonymize(ip("203.0.113.7"));
        assert_eq!(out.len(), 3 + 2 * KEPT_BYTES);
        assert!(out.starts_with("ip-"));
        assert!(out[3..].chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!out.contains("203"));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_the_same_attacker() {
        let p = salt(1);
        assert_eq!(
            p.pseudonymize(ip("203.0.113.7")),
            p.pseudonymize(ip("::ffff:203.0.113.7"))
        );
    }

    #[test]
    fn ipv6_works() {
        let p = salt(1);
        assert_ne!(
            p.pseudonymize(ip("2001:db8::1")),
            p.pseudonymize(ip("2001:db8::2"))
        );
    }

    #[test]
    fn short_salt_is_refused() {
        assert!(matches!(
            Pseudonymizer::new(vec![0; MIN_SALT_BYTES - 1]),
            Err(SaltError::TooShort(n)) if n == MIN_SALT_BYTES - 1
        ));
    }

    #[test]
    fn debug_never_shows_the_salt() {
        let p = Pseudonymizer::new(b"un-sel-tres-secret-123".to_vec()).unwrap();
        assert!(!format!("{p:?}").contains("secret"));
    }

    #[test]
    fn from_file_ignores_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("salt");
        std::fs::write(&path, b"0123456789abcdef0123\n").unwrap();
        let from_file = Pseudonymizer::from_file(&path).unwrap();
        let direct = Pseudonymizer::new(b"0123456789abcdef0123".to_vec()).unwrap();
        assert_eq!(
            from_file.pseudonymize(ip("203.0.113.7")),
            direct.pseudonymize(ip("203.0.113.7"))
        );
    }

    #[test]
    fn missing_file_is_an_error_not_a_panic() {
        assert!(matches!(
            Pseudonymizer::from_file("/nonexistent/daedalus-salt"),
            Err(SaltError::Read(_))
        ));
    }
}
