//! Validateur branché sur un vrai bus : la gateway ouvre une session, les
//! règles proposent, l'orchestrateur reçoit l'ordre, l'agent reçoit le refus.

use std::time::Duration;

use daedalus_bus::{start, Client, Component};
use daedalus_types::*;
use daedalus_validator::Validator;
use tokio::io::DuplexStream;
use tokio::time::timeout;

async fn connect(bus: &daedalus_bus::Bus, c: Component) -> Client<DuplexStream> {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    bus.attach(c, theirs).await.unwrap();
    Client::new(ours)
}

async fn next(client: &mut Client<DuplexStream>, kind: &str) -> Envelope {
    timeout(Duration::from_secs(5), async {
        loop {
            let e = client.recv().await.unwrap().expect("bus ouvert");
            if e.message.type_name() == kind {
                return e;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{kind} attendu"))
}

#[tokio::test]
async fn proposal_round_trip_through_the_bus() {
    let dir = tempfile::tempdir().unwrap();
    let journal = tokio::fs::File::create(dir.path().join("j.jsonl"))
        .await
        .unwrap();
    let (bus, _task) = start(journal);

    let mut validator_link = connect(&bus, Component::Validator).await;
    tokio::spawn(async move {
        let mut v = Validator::default();
        while let Ok(Some(e)) = validator_link.recv().await {
            for out in v.handle(&e) {
                validator_link.send(&out).await.unwrap();
            }
        }
    });
    let mut orchestrator = connect(&bus, Component::Orchestrator).await;
    let mut rules = connect(&bus, Component::Rules).await;
    let mut gateway = connect(&bus, Component::Gateway).await;

    gateway
        .send(&Envelope::new(
            "s-1",
            Message::SessionOpened(SessionOpened {
                source_pseudo: "px-1".into(),
                username: Hostile::new("root"),
                entry_node: "web-01".into(),
                mode: Mode::Rules,
            }),
        ))
        .await
        .unwrap();
    // Topologie fixe : l'orchestrateur reçoit l'ordre de créer db-02.
    let first = next(&mut orchestrator, "order").await;
    assert!(
        matches!(first.message, Message::Order(Order::Apply { ref proposal }) if proposal.node.name == "db-02")
    );
    // Les règles voient db-02 annoncé avant de proposer derrière lui.
    loop {
        let e = next(&mut rules, "fact_state").await;
        if let Message::FactState(f) = e.message {
            if f.fact_id == "f-db-02" && f.state == FactState::Announced {
                break;
            }
        }
    }

    // Proposition sur une machine atteinte : refusée `frozen`.
    let bad = Proposal {
        proposal_id: "p-0001".into(),
        author: Author::Rules,
        behind: "web-01".into(),
        node: ProposedNode {
            name: "git-01".into(),
            node_type: NodeType::Git,
            services: vec![Service::Ssh],
        },
        credentials: vec![CredentialRequest {
            cred_kind: CredKind::SshKey,
            found_on: "web-01".into(),
        }],
        breadcrumbs: vec![],
        reason: Interest::Code,
    };
    rules
        .send(&Envelope::new("s-1", Message::Proposal(bad)))
        .await
        .unwrap();
    let r = next(&mut rules, "rejected").await;
    assert_eq!(
        r.message,
        Message::Rejected(Rejected {
            proposal_id: "p-0001".into(),
            reason: RejectReason::Frozen,
        })
    );
    assert!(r.id.is_some(), "passé par le bus");
}
