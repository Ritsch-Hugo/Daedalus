//! Vue du labyrinthe pour le dashboard.
//!
//! [`Maze::apply`] plie les messages que le dashboard a le droit de lire en
//! un graphe par session : machines, état de chaque machine, liens vus par
//! l'attaquant. Aucune E/S : la même crate sert au backend (natif) et au front
//! (wasm), et se teste sans bus.
//!
//! **Aucun texte d'attaquant n'entre dans la vue.** `session_input`, `exec` et
//! `username` sont ignorés exprès. Les afficher (rejeu du terminal) viendra
//! après le MVP, comme texte brut.
//!
//! Limite du contrat v0 : le dashboard ne lit ni `proposal` ni `order`, donc
//! il ne connaît pas `behind`. Le lien vers une machine `announced` est
//! déduit (lien [`EdgeKind::Seen`] depuis la machine où se trouve
//! l'attaquant). Une machine `planned` n'a pas de lien.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use daedalus_types::{CloseReason, Envelope, FactKind, FactState, Message, Mode};
use serde::{Deserialize, Serialize};

/// Toutes les sessions vues depuis le démarrage du dashboard.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Maze {
    pub sessions: BTreeMap<String, SessionView>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionView {
    /// `None` si le dashboard a démarré après `session_opened`.
    pub mode: Option<Mode>,
    pub entry: Option<String>,
    /// Machine où se trouve l'attaquant (entrée, puis dernier pivot).
    pub current: Option<String>,
    pub closed: Option<CloseReason>,
    pub nodes: BTreeMap<String, NodeView>,
    /// Un lien par paire (de, vers), avec le type le plus fort vu.
    pub edges: Vec<Edge>,
    /// Techniques ATT&CK posées par le classifieur (identifiants, pas du texte d'attaquant).
    pub techniques: BTreeSet<String>,
    pub rejected: u32,
    pub failed_orders: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeView {
    /// État du fait `machine`. `None` tant que seul un port a été vu.
    pub state: Option<FactState>,
    /// Identifiants des faits `port` de cette machine.
    pub ports: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
}

/// Du plus faible au plus fort : un lien ne fait que monter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// Déduit : machine annoncée pendant que l'attaquant était sur `from`.
    Seen,
    Scan,
    Connect,
    Pivot,
}

/// Position d'une machine dans le dessin : colonne = distance à l'entrée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placed {
    pub name: String,
    pub column: usize,
    pub row: usize,
}

impl Maze {
    /// Applique un message. Rend `false` s'il ne change rien à la vue.
    pub fn apply(&mut self, envelope: &Envelope) -> bool {
        let relevant = matches!(
            envelope.message,
            Message::SessionOpened(_)
                | Message::FactState(_)
                | Message::Contact(_)
                | Message::Pivot(_)
                | Message::Ttp(_)
                | Message::Rejected(_)
                | Message::Applied(_)
                | Message::SessionClosed(_)
        );
        if !relevant {
            return false;
        }
        let before = self.sessions.get(&envelope.session_id).cloned();
        let s = self
            .sessions
            .entry(envelope.session_id.clone())
            .or_default();
        s.apply(&envelope.message);
        before.as_ref() != Some(s)
    }
}

impl SessionView {
    fn apply(&mut self, message: &Message) {
        match message {
            Message::SessionOpened(m) => {
                // `m.username` est du texte d'attaquant : non repris.
                self.mode = Some(m.mode);
                self.entry = Some(m.entry_node.clone());
                self.current.get_or_insert_with(|| m.entry_node.clone());
                self.nodes.entry(m.entry_node.clone()).or_default();
            }
            Message::FactState(f) => match f.kind {
                FactKind::Machine => {
                    self.nodes.entry(f.node.clone()).or_default().state = Some(f.state);
                    match (f.state, self.current.clone()) {
                        (FactState::Announced, Some(cur)) if cur != f.node => {
                            self.link(&cur, &f.node, EdgeKind::Seen)
                        }
                        (FactState::Reached, None) => self.current = Some(f.node.clone()),
                        _ => {}
                    }
                }
                FactKind::Port => {
                    self.nodes
                        .entry(f.node.clone())
                        .or_default()
                        .ports
                        .insert(f.fact_id.clone());
                }
                FactKind::Account | FactKind::File => {}
            },
            Message::Contact(c) => {
                let kind = match c.kind {
                    daedalus_types::ContactKind::Scan => EdgeKind::Scan,
                    daedalus_types::ContactKind::Connect => EdgeKind::Connect,
                };
                self.link(&c.from, &c.to, kind);
            }
            Message::Pivot(p) => {
                self.link(&p.from, &p.to, EdgeKind::Pivot);
                self.current = Some(p.to.clone());
            }
            Message::Ttp(t) => {
                self.techniques.insert(t.technique.clone());
            }
            Message::Rejected(_) => self.rejected += 1,
            Message::Applied(a) if !a.ok => self.failed_orders += 1,
            Message::SessionClosed(c) => self.closed = Some(c.reason),
            _ => {}
        }
    }

    fn link(&mut self, from: &str, to: &str, kind: EdgeKind) {
        self.nodes.entry(from.to_owned()).or_default();
        self.nodes.entry(to.to_owned()).or_default();
        match self.edges.iter_mut().find(|e| e.from == from && e.to == to) {
            Some(e) => e.kind = e.kind.max(kind),
            None => self.edges.push(Edge {
                from: from.to_owned(),
                to: to.to_owned(),
                kind,
            }),
        }
    }

    /// Place les machines : colonne = distance à l'entrée en suivant les
    /// liens. Une machine sans chemin depuis l'entrée (souvent `planned`)
    /// va dans une colonne de plus, à droite.
    pub fn layout(&self) -> Vec<Placed> {
        let mut column: BTreeMap<&str, usize> = BTreeMap::new();
        let mut queue = VecDeque::new();
        if let Some(entry) = self.entry.as_deref().or(self.current.as_deref()) {
            column.insert(entry, 0);
            queue.push_back(entry);
        }
        while let Some(n) = queue.pop_front() {
            let next = column[n] + 1;
            for e in self.edges.iter().filter(|e| e.from == n) {
                if !column.contains_key(e.to.as_str()) {
                    column.insert(&e.to, next);
                    queue.push_back(&e.to);
                }
            }
        }
        let orphan = column.values().max().map_or(0, |m| m + 1);
        let mut rows: BTreeMap<usize, usize> = BTreeMap::new();
        self.nodes
            .keys()
            .map(|name| {
                let col = column.get(name.as_str()).copied().unwrap_or(orphan);
                let row = rows.entry(col).or_default();
                let placed = Placed {
                    name: name.clone(),
                    column: col,
                    row: *row,
                };
                *row += 1;
                placed
            })
            .collect()
    }
}
