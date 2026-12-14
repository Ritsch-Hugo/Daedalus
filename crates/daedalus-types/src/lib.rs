//! Types partagés du bus Daedalus, contrat version 0 (`bus-messages.md`).
//!
//! A, B, C et D compilent contre cette crate. Toute modification ici est une
//! modification du contrat : à faire valider en équipe.

mod enums;
mod envelope;
mod hostile;
mod messages;

pub use enums::*;
pub use envelope::{DecodeError, EncodeError, Envelope, MAX_MESSAGE_BYTES, PROTOCOL_VERSION};
pub use hostile::Hostile;
pub use messages::*;
