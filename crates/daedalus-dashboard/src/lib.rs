//! Backend du dashboard. **Lecture seule.**
//!
//! - Lit le bus (compte `dashboard`) ou un flux JSONL (`daedalus-sim --stdout`),
//!   et plie chaque message dans un [`Maze`].
//! - `GET /api/maze` : la vue courante en JSON.
//! - `GET /api/events` : Server-Sent Events, la vue complète à la connexion
//!   puis à chaque changement.
//! - Le reste : fichiers du front (dossier `dist` de Trunk), si fourni.
//!
//! Seule action prévue par l'architecture, pas encore faite : demander
//! `kill_session`, traité par le validateur.

use std::convert::Infallible;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::get;
use axum::{Json, Router};
use daedalus_bus::Client;
use daedalus_maze::Maze;
use daedalus_types::Envelope;
use futures_util::stream::{self, Stream, StreamExt};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite};
use tokio::sync::broadcast;
use tower_http::services::ServeDir;

/// Vue partagée entre le lecteur du bus et les clients HTTP.
#[derive(Clone)]
pub struct Shared {
    maze: Arc<RwLock<Maze>>,
    changed: broadcast::Sender<()>,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            maze: Arc::default(),
            changed: broadcast::channel(16).0,
        }
    }
}

impl Shared {
    pub fn snapshot(&self) -> Maze {
        self.maze.read().expect("verrou de la vue").clone()
    }

    /// Applique un message et prévient les clients si la vue a changé.
    pub fn apply(&self, envelope: &Envelope) {
        let changed = self.maze.write().expect("verrou de la vue").apply(envelope);
        if changed {
            // Aucun client connecté : pas une erreur.
            let _ = self.changed.send(());
        }
    }
}

pub fn router(shared: Shared, ui: Option<PathBuf>) -> Router {
    let api = Router::new()
        .route("/api/maze", get(maze))
        .route("/api/events", get(events))
        .with_state(shared);
    match ui {
        Some(dir) => api.fallback_service(ServeDir::new(dir)),
        None => api,
    }
}

async fn maze(State(shared): State<Shared>) -> Json<Maze> {
    Json(shared.snapshot())
}

async fn events(
    State(shared): State<Shared>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = shared.changed.subscribe();
    let first = stream::once({
        let shared = shared.clone();
        async move { shared.snapshot() }
    });
    // Un client en retard (`Lagged`) reçoit simplement la vue suivante :
    // chaque événement porte la vue complète.
    let next = stream::unfold((rx, shared), |(mut rx, shared)| async move {
        match rx.recv().await {
            Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {
                Some((shared.snapshot(), (rx, shared)))
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    });
    let events = first.chain(next).map(|maze| {
        Ok(Event::default()
            .event("maze")
            .data(serde_json::to_string(&maze).expect("vue sérialisable")))
    });
    Sse::new(events).keep_alive(KeepAlive::default())
}

/// Lit le bus jusqu'à sa fermeture.
pub async fn feed_from_bus<S: AsyncRead + AsyncWrite>(
    mut client: Client<S>,
    shared: Shared,
) -> io::Result<()> {
    while let Some(envelope) = client.recv().await? {
        shared.apply(&envelope);
    }
    Ok(())
}

/// Lit un flux JSONL (une enveloppe par ligne), pour le développement sans
/// bus. Une ligne invalide est ignorée et signalée sur la sortie d'erreur.
pub async fn feed_from_lines<R: AsyncBufRead + Unpin>(reader: R, shared: Shared) -> io::Result<()> {
    let mut lines = reader.lines();
    while let Some(line) = lines.next_line().await? {
        match Envelope::from_line(&line) {
            Ok(envelope) => shared.apply(&envelope),
            Err(e) => eprintln!("daedalus-dashboard : ligne ignorée : {e}"),
        }
    }
    Ok(())
}
