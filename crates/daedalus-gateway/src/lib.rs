//! Gateway SSH du labyrinthe Daedalus (rôle A).
//!
//! L'attaquant se connecte ici. La gateway termine sa connexion SSH, ouvre une
//! seconde connexion vers web-01 et copie les octets dans les deux sens : elle
//! voit donc les frappes en clair. Chaque ligne validée part sur le bus, et le
//! flux est enregistré sur l'hôte.

pub mod accounts;
pub mod busio;
pub mod config;
mod limiter;
mod server;
mod session;

pub use server::{serve, Shared, StartError};
