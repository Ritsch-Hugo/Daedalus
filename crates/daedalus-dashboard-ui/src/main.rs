//! Front du dashboard : un graphe SVG par session, mis à jour par
//! `/api/events` (Server-Sent Events). Lecture seule.
//!
//! Construire : `trunk build` dans ce dossier, puis servir `dist/` avec
//! `daedalus-dashboard --ui crates/daedalus-dashboard-ui/dist`.

use daedalus_maze::{EdgeKind, Maze, SessionView};
use daedalus_types::FactState;
use leptos::prelude::*;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

const COL_W: usize = 170;
const ROW_H: usize = 90;
const MARGIN: usize = 50;
const RADIUS: usize = 26;

fn main() {
    leptos::mount::mount_to_body(App);
}

#[component]
fn App() -> impl IntoView {
    let (maze, set_maze) = signal(Maze::default());
    let (live, set_live) = signal(false);
    subscribe(set_maze, set_live);

    view! {
        <header>
            <h1>"Daedalus"</h1>
            <span class=move || if live.get() { "live on" } else { "live off" }>
                {move || if live.get() { "flux connecté" } else { "en attente du flux…" }}
            </span>
        </header>
        <Legend/>
        <main>
            {move || {
                let maze = maze.get();
                if maze.sessions.is_empty() {
                    view! { <p class="empty">"Aucune session pour l'instant."</p> }.into_any()
                } else {
                    maze.sessions
                        .into_iter()
                        .map(|(id, s)| view! { <Session id=id view=s/> })
                        .collect_view()
                        .into_any()
                }
            }}
        </main>
    }
}

/// S'abonne à `/api/events`. Le navigateur se reconnecte tout seul.
fn subscribe(set_maze: WriteSignal<Maze>, set_live: WriteSignal<bool>) {
    let Ok(source) = web_sys::EventSource::new("/api/events") else {
        return;
    };
    let on_maze =
        Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |event: web_sys::MessageEvent| {
            let parsed = event
                .data()
                .as_string()
                .and_then(|text| serde_json::from_str::<Maze>(&text).ok());
            if let Some(maze) = parsed {
                set_maze.set(maze);
                set_live.set(true);
            }
        });
    let _ = source.add_event_listener_with_callback("maze", on_maze.as_ref().unchecked_ref());
    let on_error = Closure::<dyn FnMut()>::new(move || set_live.set(false));
    source.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    // Vivent aussi longtemps que la page.
    on_maze.forget();
    on_error.forget();
    std::mem::forget(source);
}

#[component]
fn Session(id: String, view: SessionView) -> impl IntoView {
    let placed = view.layout();
    let pos = |name: &str| {
        placed
            .iter()
            .find(|p| p.name == name)
            .map(|p| (MARGIN + p.column * COL_W, MARGIN + p.row * ROW_H))
    };
    let width = MARGIN * 2 + placed.iter().map(|p| p.column).max().unwrap_or(0) * COL_W;
    let height = MARGIN * 2 + placed.iter().map(|p| p.row).max().unwrap_or(0) * ROW_H;

    let edges = view
        .edges
        .iter()
        .filter_map(|e| Some((pos(&e.from)?, pos(&e.to)?, e.kind)))
        .map(|((x1, y1), (x2, y2), kind)| {
            view! { <line x1=x1 y1=y1 x2=x2 y2=y2 class=edge_class(kind)/> }
        })
        .collect_view();

    let nodes = placed
        .iter()
        .map(|p| {
            let (x, y) = pos(&p.name).unwrap_or_default();
            let state = view.nodes.get(&p.name).and_then(|n| n.state);
            let here = view.current.as_deref() == Some(p.name.as_str()) && view.closed.is_none();
            let class = format!(
                "node {}{}",
                state_class(state),
                if here { " here" } else { "" }
            );
            view! {
                <g class=class>
                    <circle cx=x cy=y r=RADIUS/>
                    <text x=x y=y + RADIUS + 16>{p.name.clone()}</text>
                </g>
            }
        })
        .collect_view();

    let mode = view
        .mode
        .map(|m| format!("{m:?}").to_lowercase())
        .unwrap_or_else(|| "?".into());
    let status = match view.closed {
        Some(reason) => format!("terminée ({})", format!("{reason:?}").to_lowercase()),
        None => "en cours".into(),
    };
    let techniques = if view.techniques.is_empty() {
        "–".to_owned()
    } else {
        view.techniques
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };

    view! {
        <section class="session">
            <h2>{id}</h2>
            <p class="meta">
                "mode " <b>{mode}</b> " · " {status}
                " · propositions refusées : " {view.rejected}
                " · ordres en échec : " {view.failed_orders}
            </p>
            <svg width=width height=height viewBox=format!("0 0 {width} {height}")>
                {edges}
                {nodes}
            </svg>
            <p class="ttp">"ATT&CK : " {techniques}</p>
        </section>
    }
}

#[component]
fn Legend() -> impl IntoView {
    view! {
        <ul class="legend">
            <li><span class="dot planned"></span>"prévue"</li>
            <li><span class="dot announced"></span>"annoncée (figée)"</li>
            <li><span class="dot reached"></span>"atteinte (figée)"</li>
            <li><span class="dot here"></span>"attaquant ici"</li>
        </ul>
    }
}

fn state_class(state: Option<FactState>) -> &'static str {
    match state {
        Some(FactState::Planned) => "planned",
        Some(FactState::Announced) => "announced",
        Some(FactState::Reached) => "reached",
        None => "unknown",
    }
}

fn edge_class(kind: EdgeKind) -> &'static str {
    match kind {
        EdgeKind::Seen => "edge seen",
        EdgeKind::Scan => "edge scan",
        EdgeKind::Connect => "edge connect",
        EdgeKind::Pivot => "edge pivot",
    }
}
