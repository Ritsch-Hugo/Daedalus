//! Bus Daedalus : socket Unix, une ligne JSON par message, journal JSONL.
//!
//! - L'émetteur est identifié par son compte Linux, jamais par le message.
//! - Un type que ce compte n'a pas le droit d'envoyer est refusé.
//! - Un message n'est remis qu'aux composants qui ont le droit de le lire :
//!   l'agent LLM ne reçoit jamais de texte d'attaquant.
//! - `id` et `time` sont posés par le bus. Tout est journalisé, sauf le
//!   contenu des lignes refusées.

mod bus;
mod client;
mod journal;
mod policy;
mod server;

pub use bus::{now, start, Bus, READER_QUEUE};
pub use client::Client;
pub use journal::{DisconnectReason, JournalEntry, RefusalReason};
pub use policy::{may_read, may_send, Component, HOSTILE_TYPES, MESSAGE_TYPES};
pub use server::{serve, Accounts};
