//! Journal JSONL : une entrée par ligne, tout ce qui passe par le bus.
//!
//! Une entrée refusée ne contient jamais la ligne reçue : elle peut porter du
//! texte d'attaquant ou un mot de passe. Seuls l'émetteur, la raison et la
//! taille sont gardés.

use serde::{Deserialize, Serialize};

use daedalus_types::Envelope;

use crate::policy::Component;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum JournalEntry {
    /// Message accepté et distribué. `id` et `time` sont dans l'enveloppe.
    Accepted { from: Component, envelope: Envelope },
    /// Ligne refusée par le bus.
    Refused {
        time: String,
        from: Component,
        reason: RefusalReason,
        bytes: usize,
        /// Type annoncé, seulement s'il fait partie du contrat.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message_type: Option<String>,
    },
    /// Composant connecté.
    Connected { time: String, component: Component },
    /// Connexion fermée aussitôt : son compte Linux n'est pas dans la config.
    UnknownPeer {
        time: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uid: Option<u32>,
    },
    /// Composant déconnecté. `reason` vaut `closed` ou `slow_reader`.
    Disconnected {
        time: String,
        component: Component,
        reason: DisconnectReason,
    },
}

/// Pourquoi le bus refuse une ligne.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// Plus grande que `MAX_MESSAGE_BYTES`.
    TooLarge,
    /// Pas de l'UTF-8, JSON mal formé, type ou valeur inconnus, champ en trop,
    /// mauvaise version.
    Invalid,
    /// Ce composant n'a pas le droit d'envoyer ce type.
    NotAllowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisconnectReason {
    /// Le composant a fermé sa connexion.
    Closed,
    /// Sa file de lecture était pleine : le bus ne l'attend pas.
    SlowReader,
}

impl JournalEntry {
    pub fn to_line(&self) -> String {
        // Ne peut pas échouer : que des chaînes, des nombres et des enums.
        serde_json::to_string(self).expect("entrée de journal sérialisable")
    }
}
