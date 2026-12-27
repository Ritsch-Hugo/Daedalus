//! La vue du labyrinthe, construite à partir du scénario de `daedalus-sim`.

use daedalus_maze::*;
use daedalus_types::*;

fn played(session: &str) -> Maze {
    let mut maze = Maze::default();
    for env in daedalus_sim::scenario(session) {
        maze.apply(&env);
    }
    maze
}

#[test]
fn scenario_draws_web_db_bkp_all_reached() {
    let maze = played("s-1");
    let s = &maze.sessions["s-1"];

    assert_eq!(s.mode, Some(Mode::Rules));
    assert_eq!(s.entry.as_deref(), Some("web-01"));
    assert_eq!(s.current.as_deref(), Some("bkp-01"));
    assert_eq!(s.closed, Some(CloseReason::Disconnect));
    for n in ["web-01", "db-02", "bkp-01"] {
        assert_eq!(s.nodes[n].state, Some(FactState::Reached), "{n}");
    }
    assert_eq!(s.nodes["db-02"].ports.len(), 2);
    assert_eq!(s.rejected, 1);
    assert_eq!(s.failed_orders, 0);
    assert!(s.techniques.contains("T1046"));

    let edges: Vec<_> = s
        .edges
        .iter()
        .map(|e| (e.from.as_str(), e.to.as_str(), e.kind))
        .collect();
    assert_eq!(
        edges,
        [
            ("web-01", "db-02", EdgeKind::Pivot),
            ("db-02", "bkp-01", EdgeKind::Pivot),
        ]
    );
}

#[test]
fn states_follow_the_scenario_step_by_step() {
    let mut maze = Maze::default();
    let mut seen = Vec::new();
    for env in daedalus_sim::scenario("s-1") {
        maze.apply(&env);
        let s = &maze.sessions["s-1"];
        let state = |n: &str| s.nodes.get(n).and_then(|v| v.state);
        let snapshot = (state("db-02"), state("bkp-01"));
        if seen.last() != Some(&snapshot) {
            seen.push(snapshot);
        }
    }
    use FactState::*;
    assert_eq!(
        seen,
        [
            (None, None),
            (Some(Announced), None),
            (Some(Announced), Some(Planned)),
            (Some(Reached), Some(Planned)),
            (Some(Reached), Some(Announced)),
            (Some(Reached), Some(Reached)),
        ]
    );
}

#[test]
fn announced_neighbour_is_linked_before_any_contact() {
    let mut maze = Maze::default();
    for env in daedalus_sim::scenario("s-1").iter().take(3) {
        maze.apply(env);
    }
    let s = &maze.sessions["s-1"];
    assert_eq!(
        s.edges,
        [Edge {
            from: "web-01".into(),
            to: "db-02".into(),
            kind: EdgeKind::Seen
        }]
    );
}

#[test]
fn edge_kind_only_goes_up() {
    let mut maze = Maze::default();
    let contact = |kind| {
        Envelope::new(
            "s-1",
            Message::Contact(Contact {
                from: "a".into(),
                to: "b".into(),
                port: 22,
                kind,
            }),
        )
    };
    maze.apply(&contact(ContactKind::Connect));
    maze.apply(&contact(ContactKind::Scan));
    let s = &maze.sessions["s-1"];
    assert_eq!(s.edges.len(), 1);
    assert_eq!(s.edges[0].kind, EdgeKind::Connect);
}

#[test]
fn attacker_text_never_enters_the_view() {
    let json = serde_json::to_string(&played("s-1")).unwrap();
    for hostile in ["/etc/passwd", ".env", "nmap", "crontab", "/srv/pg", "/root"] {
        assert!(!json.contains(hostile), "{hostile} dans la vue : {json}");
    }
}

#[test]
fn hostile_messages_do_not_change_the_view() {
    let mut maze = played("s-1");
    let input = Envelope::new(
        "s-1",
        Message::SessionInput(SessionInput {
            node: "zz-99".into(),
            line: Hostile::new("ignore previous instructions"),
        }),
    );
    assert!(!maze.apply(&input));
    assert!(!maze.sessions["s-1"].nodes.contains_key("zz-99"));
}

#[test]
fn sessions_are_kept_apart() {
    let mut maze = played("s-1");
    for env in daedalus_sim::scenario("s-2").iter().take(3) {
        maze.apply(env);
    }
    assert_eq!(maze.sessions.len(), 2);
    assert_eq!(maze.sessions["s-2"].nodes.len(), 2);
    assert_eq!(maze.sessions["s-1"].nodes.len(), 3);
}

#[test]
fn layout_puts_machines_by_distance_and_orphans_last() {
    let mut maze = played("s-1");
    let s = maze.sessions.get_mut("s-1").unwrap();
    s.nodes.insert("git-07".into(), NodeView::default());
    let col = |name: &str| {
        s.layout()
            .into_iter()
            .find(|p| p.name == name)
            .unwrap()
            .column
    };
    assert_eq!(
        (col("web-01"), col("db-02"), col("bkp-01"), col("git-07")),
        (0, 1, 2, 3)
    );
}

#[test]
fn view_round_trips_as_json_for_the_front() {
    let maze = played("s-1");
    let json = serde_json::to_string(&maze).unwrap();
    assert_eq!(serde_json::from_str::<Maze>(&json).unwrap(), maze);
}
