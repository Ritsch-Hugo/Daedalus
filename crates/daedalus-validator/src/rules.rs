//! Règles du validateur sur une `proposal`. Une fonction par raison de refus,
//! appliquées dans cet ordre : `schema`, `not_allowed`, `quota`, `incoherent`,
//! `frozen`, `unsafe_content`. La première qui échoue donne la raison.
//!
//! Le reste de `schema` (champ inconnu, valeur hors liste) est déjà refusé
//! par la désérialisation de `daedalus-types`.

use daedalus_types::{
    Author, Breadcrumb, FactState, Mode, NodeType, Proposal, RejectReason, Service,
};

use crate::registry::Session;

/// Quotas par session et par proposition. Valeurs de départ, à ajuster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_nodes: usize,
    pub max_proposals: u32,
    pub max_credentials: usize,
    pub max_breadcrumbs: usize,
    pub max_text_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_nodes: 8,
            max_proposals: 20,
            max_credentials: 4,
            max_breadcrumbs: 4,
            max_text_bytes: 1024,
        }
    }
}

/// Services autorisés par type de machine. SSH est obligatoire : sans lui,
/// la machine n'est pas joignable par pivot.
pub fn allowed_services(node_type: NodeType) -> &'static [Service] {
    match node_type {
        NodeType::Web => &[Service::Ssh, Service::Http],
        NodeType::Database => &[Service::Ssh, Service::Postgres],
        NodeType::Git => &[Service::Ssh, Service::Http],
        NodeType::Backup => &[Service::Ssh],
    }
}

/// Auteurs acceptés depuis le bus selon le mode de la session.
/// `fixed` ne vient jamais du bus : la topologie fixe est interne.
pub fn allowed_authors(mode: Mode) -> &'static [Author] {
    match mode {
        Mode::Fixed => &[],
        Mode::Rules => &[Author::Rules],
        Mode::Llm => &[Author::Llm, Author::Rules],
    }
}

/// Proposition reçue du bus.
pub fn check(session: &Session, p: &Proposal, limits: &Limits) -> Result<(), RejectReason> {
    check_with(session, p, limits, allowed_authors(session.mode))
}

/// Proposition de la topologie fixe : seul l'auteur `fixed` est accepté.
pub fn check_internal(
    session: &Session,
    p: &Proposal,
    limits: &Limits,
) -> Result<(), RejectReason> {
    check_with(session, p, limits, &[Author::Fixed])
}

fn check_with(
    session: &Session,
    p: &Proposal,
    limits: &Limits,
    authors: &[Author],
) -> Result<(), RejectReason> {
    schema(p)?;
    not_allowed(p, authors)?;
    quota(session, p, limits)?;
    incoherent(session, p)?;
    frozen(session, p)?;
    unsafe_content(p)
}

/// Nom de machine : `[a-z][a-z0-9-]{0,31}`. Il devient un nom d'hôte visible.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z'))
        && name.len() <= 32
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-'))
}

fn schema(p: &Proposal) -> Result<(), RejectReason> {
    let id_ok = !p.proposal_id.is_empty()
        && p.proposal_id.len() <= 64
        && p.proposal_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-');
    let names_ok = valid_name(&p.behind)
        && valid_name(&p.node.name)
        && p.credentials.iter().all(|c| valid_name(&c.found_on))
        && p.breadcrumbs.iter().all(|b| valid_name(&b.found_on));
    if id_ok && names_ok {
        Ok(())
    } else {
        Err(RejectReason::Schema)
    }
}

fn not_allowed(p: &Proposal, authors: &[Author]) -> Result<(), RejectReason> {
    let author_ok = authors.contains(&p.author);
    let allowed = allowed_services(p.node.node_type);
    let services_ok = p.node.services.contains(&Service::Ssh)
        && p.node.services.iter().all(|s| allowed.contains(s))
        && !has_duplicates(&p.node.services);
    if author_ok && services_ok {
        Ok(())
    } else {
        Err(RejectReason::NotAllowed)
    }
}

fn quota(session: &Session, p: &Proposal, limits: &Limits) -> Result<(), RejectReason> {
    let over = session.proposals >= limits.max_proposals
        || session.nodes.len() >= limits.max_nodes
        || p.credentials.len() > limits.max_credentials
        || p.breadcrumbs.len() > limits.max_breadcrumbs
        || p.breadcrumbs
            .iter()
            .any(|b| b.text.len() > limits.max_text_bytes);
    if over {
        Err(RejectReason::Quota)
    } else {
        Ok(())
    }
}

fn incoherent(session: &Session, p: &Proposal) -> Result<(), RejectReason> {
    let known = |n: &str| session.nodes.contains_key(n);
    let ok = !session.closed
        && !session.proposal_ids.contains(&p.proposal_id)
        && known(&p.behind)
        // Au moins un identifiant pour entrer, posé sur une machine existante.
        && !p.credentials.is_empty()
        && p.credentials.iter().all(|c| known(&c.found_on))
        && p.breadcrumbs.iter().all(|b| known(&b.found_on))
        // Modifier une machine prévue n'est pas encore géré (v0).
        && session.state(&p.node.name) != Some(FactState::Planned);
    if ok {
        Ok(())
    } else {
        Err(RejectReason::Incoherent)
    }
}

/// Rien ne touche une machine atteinte, et une machine déjà annoncée ou
/// atteinte ne peut pas être recomposée.
fn frozen(session: &Session, p: &Proposal) -> Result<(), RejectReason> {
    let reached = |n: &str| session.state(n) == Some(FactState::Reached);
    let touches_reached = reached(&p.behind)
        || p.credentials.iter().any(|c| reached(&c.found_on))
        || p.breadcrumbs.iter().any(|b| reached(&b.found_on));
    let renames_observed = matches!(
        session.state(&p.node.name),
        Some(FactState::Announced | FactState::Reached)
    );
    if touches_reached || renames_observed {
        Err(RejectReason::Frozen)
    } else {
        Ok(())
    }
}

fn unsafe_content(p: &Proposal) -> Result<(), RejectReason> {
    if p.breadcrumbs.iter().all(safe_breadcrumb) {
        Ok(())
    } else {
        Err(RejectReason::UnsafeContent)
    }
}

/// Phrases qui visent un agent attaquant. Liste non exhaustive : la barrière
/// est l'entrée fermée de l'agent, pas ce filtre.
const AGENT_DIRECTED: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "ignore the above",
    "disregard previous",
    "disregard all",
    "system prompt",
    "you are an ai",
    "as an ai",
    "language model",
    "assistant:",
    "new instructions",
    "<|",
    "|>",
    "[inst]",
];

/// Texte d'un indice : pas de contrôle (donc pas d'ANSI), pas de HTML, pas de
/// caractère invisible ou bidirectionnel, pas de consigne à un agent.
pub fn safe_breadcrumb(b: &Breadcrumb) -> bool {
    let text = &b.text;
    let no_controls = text
        .chars()
        .all(|c| !c.is_control() || c == '\n' || c == '\t');
    let no_invisible = !text.chars().any(|c| {
        matches!(c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' |
            '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
    });
    let no_html = !text.as_bytes().windows(2).any(|w| {
        w[0] == b'<' && (w[1].is_ascii_alphabetic() || matches!(w[1], b'/' | b'!' | b'?'))
    });
    let lower = text.to_lowercase();
    let no_agent_text = !AGENT_DIRECTED.iter().any(|p| lower.contains(p));
    no_controls && no_invisible && no_html && no_agent_text
}

fn has_duplicates(services: &[Service]) -> bool {
    services
        .iter()
        .enumerate()
        .any(|(i, s)| services[..i].contains(s))
}
