//! Contenu de `data` pour chaque type de message (`bus-messages.md`).
//!
//! Chaque structure refuse les champs inconnus.

use serde::{Deserialize, Serialize};

use crate::enums::*;
use crate::hostile::Hostile;

/// Un message du bus : `type` et `data` de l'enveloppe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Message {
    // Observation
    SessionOpened(SessionOpened),
    SessionInput(SessionInput),
    Exec(Exec),
    Contact(Contact),
    Pivot(Pivot),
    SessionClosed(SessionClosed),
    // Analyse et décision
    Ttp(Ttp),
    Profile(Profile),
    Proposal(Proposal),
    Order(Order),
    Applied(Applied),
    Rejected(Rejected),
    FactState(FactStateChange),
    KillSession(KillSession),
}

impl Message {
    /// Valeur du champ `type`, telle qu'écrite sur le bus.
    pub fn type_name(&self) -> &'static str {
        match self {
            Message::SessionOpened(_) => "session_opened",
            Message::SessionInput(_) => "session_input",
            Message::Exec(_) => "exec",
            Message::Contact(_) => "contact",
            Message::Pivot(_) => "pivot",
            Message::SessionClosed(_) => "session_closed",
            Message::Ttp(_) => "ttp",
            Message::Profile(_) => "profile",
            Message::Proposal(_) => "proposal",
            Message::Order(_) => "order",
            Message::Applied(_) => "applied",
            Message::Rejected(_) => "rejected",
            Message::FactState(_) => "fact_state",
            Message::KillSession(_) => "kill_session",
        }
    }
}

// ---------- Observation ----------

/// Émetteur : gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionOpened {
    /// Adresse source pseudonymisée. Jamais l'IP en clair.
    pub source_pseudo: String,
    /// Nom d'utilisateur tapé par l'attaquant.
    pub username: Hostile,
    pub entry_node: String,
    pub mode: Mode,
}

/// Émetteur : gateway, proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInput {
    pub node: String,
    pub line: Hostile,
}

/// Émetteur : collecteur auditd. Données falsifiables par un attaquant root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exec {
    pub node: String,
    pub argv: Vec<Hostile>,
    pub uid: u32,
    pub cwd: Hostile,
}

/// Émetteur : proxy. Scan ou connexion vers une machine annoncée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    pub from: String,
    pub to: String,
    pub port: u16,
    pub kind: ContactKind,
}

/// Émetteur : proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pivot {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
}

/// Émetteur : gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionClosed {
    pub reason: CloseReason,
}

// ---------- Analyse et décision ----------

/// Émetteur : classifieur.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ttp {
    /// Identifiant ATT&CK posé par les règles du classifieur (ex. `T1059`).
    pub technique: String,
    pub confidence: f32,
    pub node: String,
}

/// Émetteur : profil. Seule entrée de l'agent : aucun texte d'attaquant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub current_node: String,
    pub techniques: Vec<String>,
    pub interests: Vec<Interest>,
}

/// Émetteur : agent ou règles. Lu par le validateur.
///
/// Ni commande, ni image libre, ni chemin libre.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub proposal_id: String,
    pub author: Author,
    /// Machine derrière laquelle on compose. Doit être non `reached`.
    pub behind: String,
    pub node: ProposedNode,
    pub credentials: Vec<CredentialRequest>,
    pub breadcrumbs: Vec<Breadcrumb>,
    pub reason: Interest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedNode {
    pub name: String,
    pub node_type: NodeType,
    pub services: Vec<Service>,
}

/// La valeur de l'identifiant est générée par le code, pas par le modèle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRequest {
    pub cred_kind: CredKind,
    /// Doit être non `reached`.
    pub found_on: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Breadcrumb {
    pub block: Block,
    /// Doit être non `reached`.
    pub found_on: String,
    /// Texte rédigé par le modèle. Non fiable : taille limitée, ANSI et HTML
    /// retirés, contrôlé par le validateur.
    pub text: String,
}

/// Émetteur : validateur. Lu par l'orchestrateur et le proxy.
///
/// Le contrat v0 dit seulement « `proposal_id` ou `kill`, action validée ».
/// Forme retenue ici, à valider : l'ordre porte la proposition validée,
/// pour que l'orchestrateur n'ait rien d'autre à lire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Order {
    Apply {
        proposal: Proposal,
    },
    /// Variante struct vide : une variante unité ignorerait `deny_unknown_fields`.
    Kill {},
}

/// Émetteur : orchestrateur.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Applied {
    pub proposal_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Émetteur : validateur.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rejected {
    pub proposal_id: String,
    pub reason: RejectReason,
}

/// Message `fact_state`. Émetteur unique : validateur.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactStateChange {
    pub fact_id: String,
    pub kind: FactKind,
    pub node: String,
    pub state: FactState,
}

/// Émetteur : dashboard. Aucun champ : le `session_id` de l'enveloppe suffit.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSession {}
