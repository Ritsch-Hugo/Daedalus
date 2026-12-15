//! `daedalus-validator --socket PATH`
//!
//! Lit `session_opened`, `proposal`, `pivot`, `kill_session`, `session_closed`
//! sur le bus et émet `order`, `rejected`, `fact_state`. Le compte Linux qui
//! le lance doit être déclaré `validator` dans la config du bus.

use std::process::ExitCode;

use daedalus_bus::Client;
use daedalus_validator::Validator;

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let socket = match (args.next().as_deref(), args.next(), args.next()) {
        (Some("--socket"), Some(path), None) => path,
        _ => {
            eprintln!("usage : daedalus-validator --socket PATH");
            return ExitCode::FAILURE;
        }
    };
    match run(&socket).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("daedalus-validator : {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(socket: &str) -> std::io::Result<()> {
    let mut bus = Client::connect(socket).await?;
    let mut validator = Validator::default();
    while let Some(envelope) = bus.recv().await? {
        for out in validator.handle(&envelope) {
            bus.send(&out).await?;
        }
    }
    Ok(())
}
