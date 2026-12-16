//! Code commun aux composants du rôle A (gateway, proxy, collecteur).

mod pseudonym;

pub use pseudonym::{Pseudonymizer, SaltError, MIN_SALT_BYTES};
