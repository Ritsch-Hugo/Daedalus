//! Registre des faits et validateur. **L'IA propose, seul le validateur agit.**
//!
//! [`Validator::handle`] est une fonction pure : une enveloppe reçue entre,
//! les enveloppes à émettre (`order`, `rejected`, `fact_state`) sortent.
//! Le binaire ne fait que la brancher sur le bus.

pub mod registry;
pub mod rules;

use std::collections::HashMap;

use daedalus_types::*;

use registry::{Node, Session};
pub use rules::Limits;

/// Machine d'entrée d'une session (celle de la gateway).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub node_type: NodeType,
    pub services: Vec<Service>,
}

/// Topologie fixe : la même dans les trois modes. En mode `fixed`, c'est tout
/// le labyrinthe ; en `rules` et `llm`, c'est le point de départ.
///
/// Chaque machine fixe est une proposition d'auteur `fixed`, validée par les
/// mêmes règles que les autres (sauf l'auteur).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topology {
    pub entry: Entry,
    pub fixed: Vec<Proposal>,
}

impl Default for Topology {
    /// `web-01` (entrée) → `db-02`. Valeurs de départ, à remplacer par la
    /// topologie de l'équipe.
    fn default() -> Self {
        Topology {
            entry: Entry {
                name: "web-01".into(),
                node_type: NodeType::Web,
                services: vec![Service::Ssh, Service::Http],
            },
            fixed: vec![Proposal {
                proposal_id: "p-fixed-db-02".into(),
                author: Author::Fixed,
                behind: "web-01".into(),
                node: ProposedNode {
                    name: "db-02".into(),
                    node_type: NodeType::Database,
                    services: vec![Service::Ssh, Service::Postgres],
                },
                credentials: vec![CredentialRequest {
                    cred_kind: CredKind::SshKey,
                    found_on: "web-01".into(),
                }],
                breadcrumbs: vec![Breadcrumb {
                    block: Block::ConfigFile,
                    found_on: "web-01".into(),
                    text: "DB_HOST=db-02\nDB_PORT=5432\n".into(),
                }],
                reason: Interest::Database,
            }],
        }
    }
}

pub struct Validator {
    topology: Topology,
    limits: Limits,
    sessions: HashMap<String, Session>,
}

impl Validator {
    pub fn new(topology: Topology, limits: Limits) -> Self {
        Validator {
            topology,
            limits,
            sessions: HashMap::new(),
        }
    }

    pub fn session(&self, id: &str) -> Option<&Session> {
        self.sessions.get(id)
    }

    /// Traite une enveloppe reçue du bus et rend ce qu'il faut émettre.
    pub fn handle(&mut self, envelope: &Envelope) -> Vec<Envelope> {
        let sid = envelope.session_id.as_str();
        let out = match &envelope.message {
            Message::SessionOpened(m) => self.open(sid, m),
            Message::Proposal(p) => self.propose(sid, p),
            Message::Pivot(p) => self.pivot(sid, &p.to),
            Message::KillSession(_) => vec![Message::Order(Order::Kill {})],
            Message::SessionClosed(_) => {
                if let Some(s) = self.sessions.get_mut(sid) {
                    s.closed = true;
                }
                Vec::new()
            }
            // `applied` en échec : la machine reste `planned`. Que faire de
            // plus (réessayer, retirer) est un point ouvert.
            _ => Vec::new(),
        };
        out.into_iter()
            .map(|message| Envelope::new(sid, message))
            .collect()
    }

    fn open(&mut self, sid: &str, m: &SessionOpened) -> Vec<Message> {
        if self.sessions.contains_key(sid) {
            return Vec::new();
        }
        let mut session = Session::new(m.mode);
        let entry = &self.topology.entry;
        let known_entry = m.entry_node == entry.name;
        // L'entrée est d'abord `planned` : la topologie fixe est composée avant
        // l'arrivée de l'attaquant (la clé de db-02 se trouve sur web-01).
        session.insert(
            &m.entry_node,
            Node {
                node_type: if known_entry {
                    entry.node_type
                } else {
                    NodeType::Web
                },
                services: if known_entry {
                    entry.services.clone()
                } else {
                    vec![Service::Ssh]
                },
                state: FactState::Planned,
                behind: None,
            },
        );
        let mut out = Vec::new();
        if known_entry {
            for p in &self.topology.fixed {
                // Une topologie fixe incohérente est une erreur de config :
                // elle est refusée comme le reste, et visible au journal.
                out.extend(self.accept_or_reject(&mut session, p, true));
            }
        }
        // Puis l'attaquant arrive : l'entrée se fige, ses voisins sont annoncés.
        out.extend(Self::reach(&mut session, &m.entry_node));
        self.sessions.insert(sid.to_owned(), session);
        out
    }

    fn propose(&mut self, sid: &str, p: &Proposal) -> Vec<Message> {
        let Some(session) = self.sessions.get_mut(sid) else {
            return vec![reject(p, RejectReason::Incoherent)];
        };
        let out = Self::decide(session, p, &self.limits, false);
        session.proposals += 1;
        if !session.proposal_ids.contains(&p.proposal_id) {
            session.proposal_ids.push(p.proposal_id.clone());
        }
        out
    }

    fn accept_or_reject(
        &self,
        session: &mut Session,
        p: &Proposal,
        internal: bool,
    ) -> Vec<Message> {
        let out = Self::decide(session, p, &self.limits, internal);
        session.proposal_ids.push(p.proposal_id.clone());
        out
    }

    fn decide(
        session: &mut Session,
        p: &Proposal,
        limits: &Limits,
        internal: bool,
    ) -> Vec<Message> {
        let verdict = if internal {
            rules::check_internal(session, p, limits)
        } else {
            rules::check(session, p, limits)
        };
        if let Err(reason) = verdict {
            return vec![reject(p, reason)];
        }
        let facts = session.insert(
            &p.node.name,
            Node {
                node_type: p.node.node_type,
                services: p.node.services.clone(),
                state: FactState::Planned,
                behind: Some(p.behind.clone()),
            },
        );
        let mut out = vec![Message::Order(Order::Apply {
            proposal: p.clone(),
        })];
        out.extend(facts.into_iter().map(Message::FactState));
        out
    }

    /// L'attaquant arrive sur `to` : elle se fige, ses voisins sont annoncés.
    fn pivot(&mut self, sid: &str, to: &str) -> Vec<Message> {
        match self.sessions.get_mut(sid) {
            Some(session) => Self::reach(session, to),
            None => Vec::new(),
        }
    }

    fn reach(session: &mut Session, node: &str) -> Vec<Message> {
        let mut facts = session.advance(node, FactState::Reached);
        for child in session.children(node) {
            facts.extend(session.advance(&child, FactState::Announced));
        }
        facts.into_iter().map(Message::FactState).collect()
    }
}

impl Default for Validator {
    fn default() -> Self {
        Validator::new(Topology::default(), Limits::default())
    }
}

fn reject(p: &Proposal, reason: RejectReason) -> Message {
    Message::Rejected(Rejected {
        proposal_id: p.proposal_id.clone(),
        reason,
    })
}
