//! Backend du dashboard : API JSON, flux SSE, lecture du bus et de JSONL.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use daedalus_bus::Client;
use daedalus_dashboard::*;
use daedalus_maze::Maze;
use daedalus_types::*;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use tower::ServiceExt;

const WAIT: Duration = Duration::from_secs(5);

fn scenario_jsonl() -> String {
    daedalus_sim::scenario("s-1")
        .iter()
        .map(|e| e.to_line().unwrap() + "\n")
        .collect()
}

async fn get_maze(shared: &Shared) -> Maze {
    let res = router(shared.clone(), None)
        .oneshot(Request::get("/api/maze").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn api_maze_serves_the_folded_scenario() {
    let shared = Shared::default();
    feed_from_lines(scenario_jsonl().as_bytes(), shared.clone())
        .await
        .unwrap();

    let maze = get_maze(&shared).await;
    let s = &maze.sessions["s-1"];
    assert_eq!(s.current.as_deref(), Some("bkp-01"));
    assert_eq!(s.nodes.len(), 3);
}

#[tokio::test]
async fn invalid_jsonl_lines_are_skipped() {
    let shared = Shared::default();
    let input = format!("pas du json\n{}", scenario_jsonl());
    feed_from_lines(input.as_bytes(), shared.clone())
        .await
        .unwrap();
    assert_eq!(get_maze(&shared).await.sessions.len(), 1);
}

#[tokio::test]
async fn events_send_the_view_then_every_change() {
    let shared = Shared::default();
    let res = router(shared.clone(), None)
        .oneshot(Request::get("/api/events").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/event-stream");
    let mut body = res.into_body().into_data_stream();

    let mut next_event = async || {
        let chunk = timeout(WAIT, body.next())
            .await
            .expect("événement attendu")
            .unwrap()
            .unwrap();
        let text = String::from_utf8(chunk.to_vec()).unwrap();
        let data = text
            .lines()
            .find_map(|l| l.strip_prefix("data: "))
            .expect("ligne data");
        assert!(text.starts_with("event: maze"), "{text}");
        serde_json::from_str::<Maze>(data).unwrap()
    };

    assert!(
        next_event().await.sessions.is_empty(),
        "vue vide à la connexion"
    );

    let first = &daedalus_sim::scenario("s-1")[0];
    shared.apply(first);
    let maze = next_event().await;
    assert_eq!(maze.sessions["s-1"].entry.as_deref(), Some("web-01"));
}

#[tokio::test]
async fn reads_the_bus_as_a_client() {
    let shared = Shared::default();
    let (mut bus_side, ours) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(feed_from_bus(Client::new(ours), shared.clone()));

    bus_side
        .write_all(scenario_jsonl().as_bytes())
        .await
        .unwrap();
    drop(bus_side);
    timeout(WAIT, task).await.unwrap().unwrap().unwrap();

    let s = &shared.snapshot().sessions["s-1"];
    assert_eq!(s.nodes["bkp-01"].state, Some(FactState::Reached));
}

#[tokio::test]
async fn no_route_writes_anything() {
    // Lecture seule : aucune route n'accepte POST.
    for path in ["/api/maze", "/api/events"] {
        let res = router(Shared::default(), None)
            .oneshot(Request::post(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
    }
}
