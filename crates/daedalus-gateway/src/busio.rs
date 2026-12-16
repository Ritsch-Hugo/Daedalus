//! Liaison avec le bus : envoi des messages de la gateway et réception des
//! `order` de type `kill`.
//!
//! Deux tâches séparées (une pour écrire, une pour lire) plutôt qu'un seul
//! client partagé : lire une ligne dans un `select!` pourrait perdre un
//! message à moitié reçu si l'autre branche gagnait.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use daedalus_types::{Envelope, Message, Order};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};

/// Sessions qu'on peut arrêter sur ordre du validateur.
#[derive(Default)]
pub struct Killers(Mutex<HashMap<String, oneshot::Sender<()>>>);

impl Killers {
    pub fn register(&self, session_id: &str) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.0.lock() {
            map.insert(session_id.to_string(), tx);
        }
        rx
    }

    pub fn remove(&self, session_id: &str) {
        if let Ok(mut map) = self.0.lock() {
            map.remove(session_id);
        }
    }

    /// Demande l'arrêt de la session. Faux si elle n'existe pas (ou plus).
    pub fn kill(&self, session_id: &str) -> bool {
        let sender = match self.0.lock() {
            Ok(mut map) => map.remove(session_id),
            Err(_) => None,
        };
        sender.map(|tx| tx.send(()).is_ok()).unwrap_or(false)
    }
}

/// Le bus ne répond plus : plus aucun message ne peut partir.
#[derive(Debug)]
pub struct BusClosed;

#[derive(Clone)]
pub struct BusHandle {
    tx: mpsc::Sender<Envelope>,
}

impl BusHandle {
    pub async fn send(&self, envelope: Envelope) -> Result<(), BusClosed> {
        self.tx.send(envelope).await.map_err(|_| BusClosed)
    }

    /// Se connecte au socket du bus (identité : compte Linux du processus).
    pub async fn connect(path: impl AsRef<Path>, killers: Arc<Killers>) -> io::Result<Self> {
        let stream = UnixStream::connect(path).await?;
        let (read_half, mut write_half) = stream.into_split();
        let (tx, mut rx) = mpsc::channel::<Envelope>(1024);

        tokio::spawn(async move {
            while let Some(envelope) = rx.recv().await {
                let Ok(line) = envelope.to_line() else {
                    eprintln!("gateway : message trop gros pour le bus, abandonné");
                    continue;
                };
                let written = write_half.write_all(line.as_bytes()).await.is_ok()
                    && write_half.write_all(b"\n").await.is_ok();
                if !written {
                    eprintln!("gateway : liaison avec le bus perdue");
                    return;
                }
            }
        });

        tokio::spawn(async move {
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                if let Ok(envelope) = Envelope::from_line(line.trim_end_matches(['\n', '\r'])) {
                    if let Message::Order(Order::Kill {}) = envelope.message {
                        killers.kill(&envelope.session_id);
                    }
                }
            }
        });

        Ok(Self { tx })
    }
}
