//! Registre des faits, par session. Seul le validateur l'écrit.
//!
//! v0 : faits `machine` et `port`. Les faits `account` et `file` restent à
//! faire (ils servent quand le disque d'une machine annoncée change).

use std::collections::BTreeMap;

use daedalus_types::{FactKind, FactState, FactStateChange, Mode, NodeType, Service};

/// Port exposé par un service.
pub fn port_of(service: Service) -> u16 {
    match service {
        Service::Ssh => 22,
        Service::Postgres => 5432,
        Service::Http => 80,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub node_type: NodeType,
    pub services: Vec<Service>,
    pub state: FactState,
    /// Machine depuis laquelle on l'atteint. `None` pour l'entrée.
    pub behind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub mode: Mode,
    pub nodes: BTreeMap<String, Node>,
    /// Propositions reçues, acceptées ou non (quota).
    pub proposals: u32,
    pub proposal_ids: Vec<String>,
    pub closed: bool,
}

impl Session {
    pub fn new(mode: Mode) -> Self {
        Session {
            mode,
            nodes: BTreeMap::new(),
            proposals: 0,
            proposal_ids: Vec::new(),
            closed: false,
        }
    }

    pub fn state(&self, node: &str) -> Option<FactState> {
        self.nodes.get(node).map(|n| n.state)
    }

    /// Ajoute une machine. Rend ses faits.
    pub fn insert(&mut self, name: &str, node: Node) -> Vec<FactStateChange> {
        let facts = facts_of(name, &node);
        self.nodes.insert(name.to_owned(), node);
        facts
    }

    /// Fait avancer une machine jusqu'à `state`. Ne recule jamais.
    /// Rend les faits qui ont changé.
    pub fn advance(&mut self, name: &str, state: FactState) -> Vec<FactStateChange> {
        match self.nodes.get_mut(name) {
            Some(node) if rank(node.state) < rank(state) => {
                node.state = state;
                facts_of(name, node)
            }
            _ => Vec::new(),
        }
    }

    /// Machines dont on vient depuis `name`.
    pub fn children(&self, name: &str) -> Vec<String> {
        self.nodes
            .iter()
            .filter(|(_, n)| n.behind.as_deref() == Some(name))
            .map(|(k, _)| k.clone())
            .collect()
    }
}

fn rank(state: FactState) -> u8 {
    match state {
        FactState::Planned => 0,
        FactState::Announced => 1,
        FactState::Reached => 2,
    }
}

/// Identifiants : `f-<machine>` et `f-<machine>-<port>`, uniques par session.
fn facts_of(name: &str, node: &Node) -> Vec<FactStateChange> {
    let mut facts = vec![FactStateChange {
        fact_id: format!("f-{name}"),
        kind: FactKind::Machine,
        node: name.to_owned(),
        state: node.state,
    }];
    for service in &node.services {
        let port = port_of(*service);
        facts.push(FactStateChange {
            fact_id: format!("f-{name}-{port}"),
            kind: FactKind::Port,
            node: name.to_owned(),
            state: node.state,
        });
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(state: FactState) -> Node {
        Node {
            node_type: NodeType::Database,
            services: vec![Service::Ssh, Service::Postgres],
            state,
            behind: Some("web-01".into()),
        }
    }

    #[test]
    fn insert_emits_machine_and_port_facts() {
        let mut s = Session::new(Mode::Rules);
        let facts = s.insert("db-02", node(FactState::Planned));
        let ids: Vec<_> = facts.iter().map(|f| f.fact_id.as_str()).collect();
        assert_eq!(ids, ["f-db-02", "f-db-02-22", "f-db-02-5432"]);
        assert!(facts.iter().all(|f| f.state == FactState::Planned));
    }

    #[test]
    fn state_never_goes_back() {
        let mut s = Session::new(Mode::Rules);
        s.insert("db-02", node(FactState::Reached));
        assert!(s.advance("db-02", FactState::Announced).is_empty());
        assert!(s.advance("db-02", FactState::Reached).is_empty());
        assert_eq!(s.state("db-02"), Some(FactState::Reached));
    }

    #[test]
    fn advance_unknown_node_does_nothing() {
        let mut s = Session::new(Mode::Rules);
        assert!(s.advance("ghost", FactState::Reached).is_empty());
    }
}
