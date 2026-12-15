//! `daedalus-bus --socket PATH --journal PATH --config PATH`

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::ExitCode;

use daedalus_bus::{serve, start, Accounts};
use tokio::net::UnixListener;

struct Args {
    socket: PathBuf,
    journal: PathBuf,
    config: PathBuf,
}

fn parse_args() -> Result<Args, String> {
    let mut socket = None;
    let mut journal = None;
    let mut config = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().map(PathBuf::from);
        match flag.as_str() {
            "--socket" => socket = value,
            "--journal" => journal = value,
            "--config" => config = value,
            other => return Err(format!("option inconnue : {other}")),
        }
    }
    Ok(Args {
        socket: socket.ok_or("--socket manquant")?,
        journal: journal.ok_or("--journal manquant")?,
        config: config.ok_or("--config manquant")?,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("daedalus-bus : {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args = parse_args().map_err(|e| {
        format!("{e}\nusage : daedalus-bus --socket PATH --journal PATH --config PATH")
    })?;
    let accounts = Accounts::load(&args.config)?;

    let journal = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&args.journal)
        .await
        .map_err(|e| format!("journal {} : {e}", args.journal.display()))?;

    // Un socket resté d'un arrêt précédent empêche le bind.
    if args.socket.exists() {
        std::fs::remove_file(&args.socket).map_err(|e| format!("ancien socket : {e}"))?;
    }
    let listener = UnixListener::bind(&args.socket)
        .map_err(|e| format!("socket {} : {e}", args.socket.display()))?;
    // Propriétaire et groupe seulement : les comptes des composants partagent
    // un groupe. Le contrôle fin reste fait par UID.
    std::fs::set_permissions(&args.socket, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| format!("droits du socket : {e}"))?;

    let (bus, task) = start(journal);
    eprintln!("daedalus-bus : écoute sur {}", args.socket.display());
    tokio::select! {
        r = serve(listener, accounts, bus) => r.map_err(|e| format!("accept : {e}")),
        r = task => match r {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("journal : {e}")),
            Err(e) => Err(format!("tâche du bus : {e}")),
        },
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}
