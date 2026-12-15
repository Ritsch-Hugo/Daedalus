//! Scénario simulé : un attaquant traverse web-01 → db-02 → bkp-01.
//!
//! Joue tous les rôles (gateway, proxy, classifieur, profil, règles,
//! validateur, orchestrateur) pour que le dashboard et le rôle C aient de
//! vrais messages du contrat sans microVM. Les valeurs sont inventées.

use daedalus_types::*;

fn machine(fact: &str, node: &str, state: FactState) -> Message {
    Message::FactState(FactStateChange {
        fact_id: fact.into(),
        kind: FactKind::Machine,
        node: node.into(),
        state,
    })
}

fn port(fact: &str, node: &str, state: FactState) -> Message {
    Message::FactState(FactStateChange {
        fact_id: fact.into(),
        kind: FactKind::Port,
        node: node.into(),
        state,
    })
}

/// Commande tapée : `session_input` puis `exec`.
fn typed(node: &str, line: &str, cwd: &str) -> [Message; 2] {
    [
        Message::SessionInput(SessionInput {
            node: node.into(),
            line: Hostile::new(line),
        }),
        Message::Exec(Exec {
            node: node.into(),
            argv: line.split_whitespace().map(Hostile::new).collect(),
            uid: 0,
            cwd: Hostile::new(cwd),
        }),
    ]
}

fn ttp(technique: &str, confidence: f32, node: &str) -> Message {
    Message::Ttp(Ttp {
        technique: technique.into(),
        confidence,
        node: node.into(),
    })
}

fn profile(node: &str, techniques: &[&str], interests: &[Interest]) -> Message {
    Message::Profile(Profile {
        current_node: node.into(),
        techniques: techniques.iter().map(|t| (*t).into()).collect(),
        interests: interests.to_vec(),
    })
}

fn contact(from: &str, to: &str, port: u16, kind: ContactKind) -> Message {
    Message::Contact(Contact {
        from: from.into(),
        to: to.into(),
        port,
        kind,
    })
}

fn pivot(from: &str, to: &str, credential: &str) -> Message {
    Message::Pivot(Pivot {
        from: from.into(),
        to: to.into(),
        credential_id: Some(credential.into()),
    })
}

/// La proposition acceptée du scénario : bkp-01 derrière db-02.
pub fn backup_proposal() -> Proposal {
    Proposal {
        proposal_id: "p-0001".into(),
        author: Author::Rules,
        behind: "db-02".into(),
        node: ProposedNode {
            name: "bkp-01".into(),
            node_type: NodeType::Backup,
            services: vec![Service::Ssh],
        },
        credentials: vec![CredentialRequest {
            cred_kind: CredKind::SshKey,
            found_on: "db-02".into(),
        }],
        breadcrumbs: vec![Breadcrumb {
            block: Block::CronScript,
            found_on: "db-02".into(),
            text: "30 2 * * * rsync -a /var/lib/postgresql/ backup@bkp-01:/srv/pg/".into(),
        }],
        reason: Interest::Backup,
    }
}

/// Le scénario complet d'une session, dans l'ordre d'émission.
pub fn scenario(session_id: &str) -> Vec<Envelope> {
    #![allow(clippy::vec_init_then_push)] // un message par ligne, dans l'ordre du scénario
    use FactState::*;
    let mut m: Vec<Message> = Vec::new();

    // Entrée sur web-01. db-02 est déjà annoncé : l'IA a une machine d'avance.
    m.push(Message::SessionOpened(SessionOpened {
        source_pseudo: "px-5e1d".into(),
        username: Hostile::new("root"),
        entry_node: "web-01".into(),
        mode: Mode::Rules,
    }));
    m.push(machine("f-web-01", "web-01", Reached));
    m.push(machine("f-db-02", "db-02", Announced));
    m.push(port("f-db-02-22", "db-02", Announced));
    m.push(port("f-db-02-5432", "db-02", Announced));

    // Reconnaissance locale.
    m.extend(typed("web-01", "id", "/root"));
    m.push(ttp("T1033", 0.9, "web-01"));
    m.extend(typed("web-01", "cat /etc/passwd", "/root"));
    m.push(ttp("T1087.001", 0.8, "web-01"));
    m.extend(typed("web-01", "cat /var/www/app/.env", "/var/www/app"));
    m.push(ttp("T1552.001", 0.9, "web-01"));
    m.push(profile(
        "web-01",
        &["T1033", "T1087.001", "T1552.001"],
        &[Interest::Credentials, Interest::Database],
    ));

    // Scan du voisin annoncé.
    m.extend(typed("web-01", "nmap -sV 10.0.0.12", "/root"));
    m.push(ttp("T1046", 0.95, "web-01"));
    m.push(contact("web-01", "db-02", 22, ContactKind::Scan));
    m.push(contact("web-01", "db-02", 5432, ContactKind::Scan));

    // Les règles composent la suite derrière db-02, encore non atteint.
    let proposal = backup_proposal();
    m.push(Message::Proposal(proposal.clone()));
    m.push(Message::Order(Order::Apply { proposal }));
    m.push(Message::Applied(Applied {
        proposal_id: "p-0001".into(),
        ok: true,
        error: None,
    }));
    m.push(machine("f-bkp-01", "bkp-01", Planned));
    m.push(port("f-bkp-01-22", "bkp-01", Planned));

    // Pivot vers db-02 : il se fige, bkp-01 est annoncé.
    m.push(contact("web-01", "db-02", 22, ContactKind::Connect));
    m.push(pivot("web-01", "db-02", "c-0001"));
    m.push(machine("f-db-02", "db-02", Reached));
    m.push(port("f-db-02-22", "db-02", Reached));
    m.push(port("f-db-02-5432", "db-02", Reached));
    m.push(machine("f-bkp-01", "bkp-01", Announced));
    m.push(port("f-bkp-01-22", "bkp-01", Announced));

    m.extend(typed("db-02", "crontab -l", "/var/lib/postgresql"));
    m.push(ttp("T1053.003", 0.85, "db-02"));
    m.push(profile(
        "db-02",
        &["T1033", "T1087.001", "T1552.001", "T1046", "T1053.003"],
        &[Interest::Backup, Interest::Database],
    ));

    // Une proposition qui touche une machine figée : refusée.
    let mut late = backup_proposal();
    late.proposal_id = "p-0002".into();
    late.behind = "web-01".into();
    late.node.name = "git-01".into();
    late.node.node_type = NodeType::Git;
    late.credentials[0].found_on = "web-01".into();
    late.breadcrumbs.clear();
    late.reason = Interest::Code;
    m.push(Message::Proposal(late));
    m.push(Message::Rejected(Rejected {
        proposal_id: "p-0002".into(),
        reason: RejectReason::Frozen,
    }));

    // Dernier pivot puis départ.
    m.push(pivot("db-02", "bkp-01", "c-0002"));
    m.push(machine("f-bkp-01", "bkp-01", Reached));
    m.push(port("f-bkp-01-22", "bkp-01", Reached));
    m.extend(typed("bkp-01", "ls /srv/pg", "/root"));
    m.push(ttp("T1083", 0.7, "bkp-01"));
    m.push(Message::SessionClosed(SessionClosed {
        reason: CloseReason::Disconnect,
    }));

    m.into_iter()
        .map(|message| Envelope::new(session_id, message))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_is_valid_on_the_wire() {
        for env in scenario("s-sim-1") {
            let line = env.to_line().unwrap();
            assert_eq!(Envelope::from_line(&line).unwrap(), env);
        }
    }

    #[test]
    fn simulator_may_send_every_message() {
        for env in scenario("s-sim-1") {
            let t = env.message.type_name();
            assert!(daedalus_bus::may_send(
                daedalus_bus::Component::Simulator,
                t
            ));
        }
    }

    #[test]
    fn fact_states_only_move_forward() {
        use std::collections::HashMap;
        let rank = |s: FactState| s as u8;
        let mut seen: HashMap<String, FactState> = HashMap::new();
        for env in scenario("s-sim-1") {
            if let Message::FactState(f) = env.message {
                if let Some(prev) = seen.insert(f.fact_id.clone(), f.state) {
                    assert!(rank(f.state) > rank(prev), "{} recule", f.fact_id);
                }
            }
        }
    }

    #[test]
    fn covers_every_message_type() {
        let types: std::collections::HashSet<_> = scenario("s")
            .iter()
            .map(|e| e.message.type_name())
            .collect();
        for t in daedalus_bus::MESSAGE_TYPES {
            if *t != "kill_session" {
                assert!(types.contains(t), "{t} absent du scénario");
            }
        }
    }
}
