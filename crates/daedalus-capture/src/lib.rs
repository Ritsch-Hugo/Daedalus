//! Code commun aux composants du rôle A (gateway, proxy, collecteur).

mod lines;
mod pseudonym;
mod recorder;

pub use lines::{escape_control, LineSplitter, TRUNCATED_MARK};
pub use pseudonym::{Pseudonymizer, SaltError, MIN_SALT_BYTES};
pub use recorder::{Direction, RecordError, Recorder};
