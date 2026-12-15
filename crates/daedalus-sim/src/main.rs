//! `daedalus-sim [--socket PATH | --stdout] [--delay-ms N] [--sessions N]`
//!
//! Joue le scénario sur le bus (compte déclaré `simulator` dans la config du
//! bus) ou l'écrit en JSONL sur la sortie standard.

use std::process::ExitCode;
use std::time::Duration;

use daedalus_bus::Client;
use daedalus_sim::scenario;

const USAGE: &str = "usage : daedalus-sim [--socket PATH | --stdout] [--delay-ms N] [--sessions N]";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("daedalus-sim : {e}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let mut socket = None;
    let mut stdout = false;
    let mut delay = Duration::from_millis(300);
    let mut sessions = 1u32;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--stdout" => stdout = true,
            "--socket" => socket = Some(args.next().ok_or("--socket sans valeur")?),
            "--delay-ms" => {
                let n = args.next().ok_or("--delay-ms sans valeur")?;
                delay = Duration::from_millis(n.parse().map_err(|_| "--delay-ms invalide")?);
            }
            "--sessions" => {
                let n = args.next().ok_or("--sessions sans valeur")?;
                sessions = n.parse().map_err(|_| "--sessions invalide")?;
            }
            other => return Err(format!("option inconnue : {other}")),
        }
    }

    let mut client = match (&socket, stdout) {
        (Some(path), false) => Some(
            Client::connect(path)
                .await
                .map_err(|e| format!("connexion à {path} : {e}"))?,
        ),
        (None, true) => None,
        _ => return Err("choisir --socket PATH ou --stdout".into()),
    };

    for n in 1..=sessions {
        for envelope in scenario(&format!("s-sim-{n}")) {
            match client.as_mut() {
                Some(c) => c.send(&envelope).await.map_err(|e| e.to_string())?,
                None => println!("{}", envelope.to_line().map_err(|e| e.to_string())?),
            }
            tokio::time::sleep(delay).await;
        }
    }
    Ok(())
}
