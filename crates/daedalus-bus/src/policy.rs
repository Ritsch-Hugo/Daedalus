//! Droits d'envoi et de lecture par composant (`bus-messages.md`, colonnes
//! « Émetteur » et « Lecteurs »).
//!
//! Les droits sont du code, pas de la config : les changer modifie le contrat.
//! La config ne fait qu'associer un compte Linux à un composant.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Un composant connecté au bus. Le bus le connaît par son compte Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Component {
    Gateway,
    Proxy,
    /// Collecteur auditd (émetteur de `exec`, propriétaire à trancher).
    AuditCollector,
    Classifier,
    /// Construit le `profile` à partir des `ttp`.
    Profiler,
    /// Agent LLM. Ne lit jamais un message qui porte du texte d'attaquant.
    Agent,
    /// Mode `rules` (et repli de l'agent).
    Rules,
    Validator,
    Orchestrator,
    Dashboard,
    /// Émetteur d'événements simulés. Outil de dev : peut tout envoyer, ne lit
    /// rien. À ne pas déclarer dans la config d'un déploiement réel.
    Simulator,
}

impl Component {
    pub const ALL: &'static [Component] = &[
        Component::Gateway,
        Component::Proxy,
        Component::AuditCollector,
        Component::Classifier,
        Component::Profiler,
        Component::Agent,
        Component::Rules,
        Component::Validator,
        Component::Orchestrator,
        Component::Dashboard,
        Component::Simulator,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Component::Gateway => "gateway",
            Component::Proxy => "proxy",
            Component::AuditCollector => "audit_collector",
            Component::Classifier => "classifier",
            Component::Profiler => "profiler",
            Component::Agent => "agent",
            Component::Rules => "rules",
            Component::Validator => "validator",
            Component::Orchestrator => "orchestrator",
            Component::Dashboard => "dashboard",
            Component::Simulator => "simulator",
        }
    }
}

impl fmt::Display for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Component {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Component::ALL
            .iter()
            .copied()
            .find(|c| c.name() == s)
            .ok_or_else(|| format!("composant inconnu : {s}"))
    }
}

/// Tous les types de messages du contrat v0, tels qu'écrits dans `type`.
pub const MESSAGE_TYPES: &[&str] = &[
    "session_opened",
    "session_input",
    "exec",
    "contact",
    "pivot",
    "session_closed",
    "ttp",
    "profile",
    "proposal",
    "order",
    "applied",
    "rejected",
    "fact_state",
    "kill_session",
];

/// Types dont `data` contient un champ `Hostile` (texte écrit par l'attaquant).
pub const HOSTILE_TYPES: &[&str] = &["session_opened", "session_input", "exec"];

/// `component` a-t-il le droit d'envoyer un message de ce type ?
pub fn may_send(component: Component, message_type: &str) -> bool {
    use Component::*;
    match component {
        Simulator => MESSAGE_TYPES.contains(&message_type),
        Gateway => matches!(
            message_type,
            "session_opened" | "session_input" | "session_closed"
        ),
        Proxy => matches!(message_type, "session_input" | "contact" | "pivot"),
        AuditCollector => message_type == "exec",
        Classifier => message_type == "ttp",
        Profiler => message_type == "profile",
        Agent | Rules => message_type == "proposal",
        Validator => matches!(message_type, "order" | "rejected" | "fact_state"),
        Orchestrator => message_type == "applied",
        Dashboard => message_type == "kill_session",
    }
}

/// `component` a-t-il le droit de recevoir un message de ce type ?
///
/// Écarts avec la colonne « Lecteurs » du contrat, à valider en équipe :
/// - « IA » est lu comme `profiler` et `rules`, plus `agent` seulement pour
///   `pivot` : `session_opened` porte `username`, texte d'attaquant.
/// - `order` est aussi lu par `gateway`, qui ferme la session sur `kill`
///   (`repartition.md`).
/// - `rejected` et `fact_state` sont aussi lus par `rules`, qui propose comme
///   l'agent.
pub fn may_read(component: Component, message_type: &str) -> bool {
    use Component::*;
    let readers: &[Component] = match message_type {
        "session_opened" => &[Profiler, Rules, Validator, Dashboard],
        "session_input" => &[Dashboard],
        "exec" => &[Classifier, Dashboard],
        "contact" => &[Validator, Dashboard],
        "pivot" => &[Validator, Profiler, Agent, Rules, Dashboard],
        "session_closed" => &[
            Gateway,
            Proxy,
            AuditCollector,
            Classifier,
            Profiler,
            Agent,
            Rules,
            Validator,
            Orchestrator,
            Dashboard,
        ],
        "ttp" => &[Profiler, Dashboard],
        "profile" => &[Agent, Rules, Dashboard],
        "proposal" => &[Validator],
        "order" => &[Orchestrator, Proxy, Gateway],
        "applied" => &[Validator, Dashboard],
        "rejected" => &[Agent, Rules, Dashboard],
        "fact_state" => &[Agent, Rules, Proxy, Dashboard],
        "kill_session" => &[Validator],
        _ => &[],
    };
    readers.contains(&component)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_names_round_trip() {
        for c in Component::ALL {
            assert_eq!(c.name().parse::<Component>(), Ok(*c));
        }
        assert!("root".parse::<Component>().is_err());
    }

    #[test]
    fn agent_never_reads_attacker_text() {
        for t in HOSTILE_TYPES {
            assert!(!may_read(Component::Agent, t), "l'agent lit {t}");
        }
    }

    #[test]
    fn only_validator_writes_decisions() {
        for t in ["order", "rejected", "fact_state"] {
            for c in Component::ALL {
                let expected = matches!(c, Component::Validator | Component::Simulator);
                assert_eq!(may_send(*c, t), expected, "{c} / {t}");
            }
        }
    }

    #[test]
    fn every_type_has_a_sender_and_a_reader() {
        for t in MESSAGE_TYPES {
            let real = Component::ALL
                .iter()
                .filter(|c| **c != Component::Simulator);
            assert!(
                real.clone().any(|c| may_send(*c, t)),
                "personne n'envoie {t}"
            );
            assert!(real.clone().any(|c| may_read(*c, t)), "personne ne lit {t}");
        }
    }

    #[test]
    fn simulator_reads_nothing() {
        for t in MESSAGE_TYPES {
            assert!(!may_read(Component::Simulator, t));
        }
    }

    #[test]
    fn unknown_type_is_neither_sent_nor_read() {
        for c in Component::ALL {
            assert!(!may_send(*c, "shell"));
            assert!(!may_read(*c, "shell"));
        }
    }
}
