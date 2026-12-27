//! `daedalus-dashboard (--socket PATH | --stdin) [--listen ADDR] [--ui DIR]`
//!
//! Écoute sur `127.0.0.1:8080` par défaut : le dashboard n'est pas exposé.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use daedalus_bus::Client;
use daedalus_dashboard::{feed_from_bus, feed_from_lines, router, Shared};
use tokio::io::BufReader;

const USAGE: &str =
    "usage : daedalus-dashboard (--socket PATH | --stdin) [--listen ADDR] [--ui DIR]";

enum Source {
    Socket(PathBuf),
    Stdin,
}

struct Args {
    source: Source,
    listen: SocketAddr,
    ui: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    let mut source = None;
    let mut listen: SocketAddr = ([127, 0, 0, 1], 8080).into();
    let mut ui = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--stdin" => source = Some(Source::Stdin),
            "--socket" => {
                source = Some(Source::Socket(
                    args.next().ok_or("--socket sans valeur")?.into(),
                ))
            }
            "--listen" => {
                let v = args.next().ok_or("--listen sans valeur")?;
                listen = v.parse().map_err(|_| format!("--listen invalide : {v}"))?;
            }
            "--ui" => ui = Some(args.next().ok_or("--ui sans valeur")?.into()),
            other => return Err(format!("option inconnue : {other}")),
        }
    }
    Ok(Args {
        source: source.ok_or("choisir --socket PATH ou --stdin")?,
        listen,
        ui,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("daedalus-dashboard : {e}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args = parse_args()?;
    let shared = Shared::default();

    match args.source {
        Source::Socket(path) => {
            let client = Client::connect(&path)
                .await
                .map_err(|e| format!("connexion à {} : {e}", path.display()))?;
            let shared = shared.clone();
            tokio::spawn(async move {
                match feed_from_bus(client, shared).await {
                    Ok(()) => eprintln!("daedalus-dashboard : bus fermé"),
                    Err(e) => eprintln!("daedalus-dashboard : lecture du bus : {e}"),
                }
            });
        }
        Source::Stdin => {
            let shared = shared.clone();
            tokio::spawn(async move {
                let stdin = BufReader::new(tokio::io::stdin());
                if let Err(e) = feed_from_lines(stdin, shared).await {
                    eprintln!("daedalus-dashboard : lecture de stdin : {e}");
                }
            });
        }
    }

    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .map_err(|e| format!("écoute sur {} : {e}", args.listen))?;
    eprintln!("daedalus-dashboard : http://{}", args.listen);
    axum::serve(listener, router(shared, args.ui))
        .await
        .map_err(|e| e.to_string())
}
