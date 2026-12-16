//! `daedalus-gateway --config PATH`

use std::process::ExitCode;

use daedalus_gateway::config::Config;
use daedalus_gateway::{serve, Shared};
use tokio::net::TcpListener;

const USAGE: &str = "usage : daedalus-gateway --config PATH";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("daedalus-gateway : {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = match (args.next().as_deref(), args.next()) {
        (Some("--config"), Some(path)) => path,
        _ => return Err(USAGE.into()),
    };
    let config = Config::load(path)?;
    let listener = TcpListener::bind(&config.listen).await?;
    let shared = Shared::new(config).await?;
    serve(shared, listener).await?;
    Ok(())
}
