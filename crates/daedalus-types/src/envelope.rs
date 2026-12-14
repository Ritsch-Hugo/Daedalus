use std::fmt;

use serde::{Deserialize, Serialize};

use crate::messages::Message;

/// Version du contrat portée par le champ `v`.
pub const PROTOCOL_VERSION: u32 = 0;

/// Taille maximale d'une ligne sur le bus (64 Kio, à ajuster).
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// Enveloppe commune : `{ "v", "type", "id", "time", "session_id", "data" }`.
///
/// `id` et `time` sont posés par le bus : un émetteur les laisse à `None`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawEnvelope")]
pub struct Envelope {
    pub v: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Horodatage RFC 3339 posé par le bus.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    pub session_id: String,
    #[serde(flatten)]
    pub message: Message,
}

impl Envelope {
    /// Enveloppe prête à envoyer par un composant (sans `id` ni `time`).
    pub fn new(session_id: impl Into<String>, message: Message) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id: None,
            time: None,
            session_id: session_id.into(),
            message,
        }
    }

    /// Lit une ligne du bus. Refuse une ligne trop grosse avant de la parser.
    pub fn from_line(line: &str) -> Result<Self, DecodeError> {
        if line.len() > MAX_MESSAGE_BYTES {
            return Err(DecodeError::TooLarge(line.len()));
        }
        serde_json::from_str(line).map_err(DecodeError::Invalid)
    }

    /// Écrit une ligne du bus, sans le `\n` final.
    pub fn to_line(&self) -> Result<String, EncodeError> {
        let line = serde_json::to_string(self).map_err(EncodeError::Json)?;
        if line.len() > MAX_MESSAGE_BYTES {
            return Err(EncodeError::TooLarge(line.len()));
        }
        Ok(line)
    }
}

/// Forme brute lue sur le fil, avant de valider `type` et `data`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnvelope {
    v: u32,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    time: Option<String>,
    session_id: String,
    #[serde(rename = "type")]
    kind: String,
    data: serde_json::Value,
}

impl TryFrom<RawEnvelope> for Envelope {
    type Error = String;

    fn try_from(raw: RawEnvelope) -> Result<Self, Self::Error> {
        if raw.v != PROTOCOL_VERSION {
            return Err(format!(
                "version {} non prise en charge (attendu {PROTOCOL_VERSION})",
                raw.v
            ));
        }
        let message: Message =
            serde_json::from_value(serde_json::json!({ "type": raw.kind, "data": raw.data }))
                .map_err(|e| e.to_string())?;
        Ok(Envelope {
            v: raw.v,
            id: raw.id,
            time: raw.time,
            session_id: raw.session_id,
            message,
        })
    }
}

#[derive(Debug)]
pub enum DecodeError {
    /// Ligne plus grande que `MAX_MESSAGE_BYTES` (taille reçue).
    TooLarge(usize),
    /// JSON mal formé, type inconnu, valeur hors liste, champ inconnu ou version.
    Invalid(serde_json::Error),
}

#[derive(Debug)]
pub enum EncodeError {
    TooLarge(usize),
    Json(serde_json::Error),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::TooLarge(n) => write!(
                f,
                "message trop gros : {n} octets (max {MAX_MESSAGE_BYTES})"
            ),
            DecodeError::Invalid(e) => write!(f, "message invalide : {e}"),
        }
    }
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::TooLarge(n) => write!(
                f,
                "message trop gros : {n} octets (max {MAX_MESSAGE_BYTES})"
            ),
            EncodeError::Json(e) => write!(f, "sérialisation impossible : {e}"),
        }
    }
}

impl std::error::Error for DecodeError {}
impl std::error::Error for EncodeError {}
