//! Cœur du bus : une tâche unique reçoit toutes les lignes, les contrôle,
//! pose `id` et `time`, journalise, puis distribue aux lecteurs autorisés.
//!
//! Une seule tâche = un seul ordre : le journal et chaque lecteur voient les
//! messages dans le même ordre.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::SystemTime;

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter,
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use daedalus_types::{DecodeError, Envelope, MAX_MESSAGE_BYTES};

use crate::journal::{DisconnectReason, JournalEntry, RefusalReason};
use crate::policy::{may_read, may_send, Component, MESSAGE_TYPES};

/// Messages en attente par lecteur avant qu'il soit jugé trop lent.
pub const READER_QUEUE: usize = 1024;

/// Horodatage RFC 3339 en millisecondes, UTC (`2026-12-08T14:32:05.120Z`).
pub fn now() -> String {
    humantime::format_rfc3339_millis(SystemTime::now()).to_string()
}

type ConnId = u64;

enum Event {
    Connect {
        conn: ConnId,
        component: Component,
        outbox: mpsc::Sender<Arc<str>>,
        kill: oneshot::Sender<()>,
    },
    Line {
        conn: ConnId,
        line: Line,
    },
    Disconnect {
        conn: ConnId,
    },
    UnknownPeer {
        uid: Option<u32>,
    },
}

enum Line {
    Complete(Vec<u8>),
    TooLarge(usize),
}

/// Poignée sur le bus en marche. Se clone librement.
#[derive(Clone)]
pub struct Bus {
    events: mpsc::Sender<Event>,
    next_conn: Arc<std::sync::atomic::AtomicU64>,
}

/// Lance le bus. Le journal reçoit une entrée JSON par ligne.
///
/// La tâche rendue s'arrête en erreur si le journal ne peut plus être écrit :
/// le bus ne distribue rien qu'il n'a pas journalisé.
pub fn start<W>(journal: W) -> (Bus, JoinHandle<io::Result<()>>)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (events, rx) = mpsc::channel(READER_QUEUE);
    let task = tokio::spawn(run(rx, BufWriter::new(journal)));
    let bus = Bus {
        events,
        next_conn: Arc::new(std::sync::atomic::AtomicU64::new(1)),
    };
    (bus, task)
}

impl Bus {
    /// Branche un flux déjà identifié sur le bus.
    ///
    /// L'identité vient de l'appelant (compte Linux via [`crate::serve`], ou
    /// un test) : jamais d'un champ du message.
    pub async fn attach<S>(&self, component: Component, stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let conn = self
            .next_conn
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (read_half, write_half) = tokio::io::split(stream);
        let (outbox, inbox) = mpsc::channel(READER_QUEUE);
        let (kill, killed) = oneshot::channel();

        self.events
            .send(Event::Connect {
                conn,
                component,
                outbox,
                kill,
            })
            .await
            .map_err(|_| bus_stopped())?;

        tokio::spawn(write_loop(write_half, inbox));
        tokio::spawn(read_loop(
            conn,
            BufReader::new(read_half),
            self.events.clone(),
            killed,
        ));
        Ok(())
    }

    /// Signale une connexion refusée faute de compte connu (journalisé).
    pub(crate) async fn unknown_peer(&self, uid: Option<u32>) {
        let _ = self.events.send(Event::UnknownPeer { uid }).await;
    }
}

fn bus_stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "bus arrêté")
}

async fn write_loop<W: AsyncWrite + Unpin>(writer: W, mut inbox: mpsc::Receiver<Arc<str>>) {
    let mut writer = BufWriter::new(writer);
    while let Some(line) = inbox.recv().await {
        let ok = writer.write_all(line.as_bytes()).await.is_ok()
            && writer.write_all(b"\n").await.is_ok()
            && (!inbox.is_empty() || writer.flush().await.is_ok());
        if !ok {
            return;
        }
    }
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
}

async fn read_loop<R: AsyncBufRead + Unpin>(
    conn: ConnId,
    mut reader: R,
    events: mpsc::Sender<Event>,
    mut killed: oneshot::Receiver<()>,
) {
    loop {
        let line = tokio::select! {
            _ = &mut killed => return,
            line = read_capped_line(&mut reader, MAX_MESSAGE_BYTES) => line,
        };
        match line {
            Ok(Some(line)) => {
                if events.send(Event::Line { conn, line }).await.is_err() {
                    return;
                }
            }
            Ok(None) | Err(_) => {
                let _ = events.send(Event::Disconnect { conn }).await;
                return;
            }
        }
    }
}

/// Lit jusqu'au prochain `\n` sans jamais garder plus de `max` octets.
///
/// Une ligne trop longue est lue jusqu'au bout puis jetée : la suivante est
/// traitée normalement. `None` en fin de flux.
async fn read_capped_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> io::Result<Option<Line>> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(match total {
                0 => None,
                _ if total > max => Some(Line::TooLarge(total)),
                _ => Some(Line::Complete(buf)),
            });
        }
        let (chunk, found) = match available.iter().position(|b| *b == b'\n') {
            Some(i) => (&available[..i], i + 1),
            None => (available, 0),
        };
        let chunk_len = chunk.len();
        if total + chunk_len <= max {
            buf.extend_from_slice(chunk);
        } else {
            buf = Vec::new();
        }
        total += chunk_len;
        if found > 0 {
            reader.consume(found);
            return Ok(Some(if total > max {
                Line::TooLarge(total)
            } else {
                Line::Complete(buf)
            }));
        }
        reader.consume(chunk_len);
    }
}

struct Connection {
    component: Component,
    outbox: mpsc::Sender<Arc<str>>,
    kill: Option<oneshot::Sender<()>>,
}

struct State<W> {
    journal: BufWriter<W>,
    connections: HashMap<ConnId, Connection>,
    next_message: u64,
}

async fn run<W: AsyncWrite + Unpin>(
    mut events: mpsc::Receiver<Event>,
    journal: BufWriter<W>,
) -> io::Result<()> {
    let mut state = State {
        journal,
        connections: HashMap::new(),
        next_message: 1,
    };
    while let Some(event) = events.recv().await {
        state.handle(event).await?;
    }
    state.journal.flush().await
}

impl<W: AsyncWrite + Unpin> State<W> {
    async fn journal(&mut self, entry: JournalEntry) -> io::Result<()> {
        self.journal.write_all(entry.to_line().as_bytes()).await?;
        self.journal.write_all(b"\n").await?;
        self.journal.flush().await
    }

    async fn handle(&mut self, event: Event) -> io::Result<()> {
        match event {
            Event::Connect {
                conn,
                component,
                outbox,
                kill,
            } => {
                self.connections.insert(
                    conn,
                    Connection {
                        component,
                        outbox,
                        kill: Some(kill),
                    },
                );
                self.journal(JournalEntry::Connected {
                    time: now(),
                    component,
                })
                .await
            }
            Event::Disconnect { conn } => {
                self.drop_connection(conn, DisconnectReason::Closed).await
            }
            Event::UnknownPeer { uid } => {
                self.journal(JournalEntry::UnknownPeer { time: now(), uid })
                    .await
            }
            Event::Line { conn, line } => {
                let Some(from) = self.connections.get(&conn).map(|c| c.component) else {
                    // Connexion déjà retirée (lecteur lent) : on ignore.
                    return Ok(());
                };
                self.handle_line(conn, from, line).await
            }
        }
    }

    async fn handle_line(&mut self, conn: ConnId, from: Component, line: Line) -> io::Result<()> {
        let bytes = match line {
            Line::TooLarge(n) => return self.refuse(from, RefusalReason::TooLarge, n, None).await,
            Line::Complete(bytes) => bytes,
        };
        let size = bytes.len();
        let Ok(text) = String::from_utf8(bytes) else {
            return self.refuse(from, RefusalReason::Invalid, size, None).await;
        };
        let text = text.strip_suffix('\r').unwrap_or(&text);

        let mut envelope = match Envelope::from_line(text) {
            Ok(envelope) => envelope,
            Err(DecodeError::TooLarge(n)) => {
                return self.refuse(from, RefusalReason::TooLarge, n, None).await
            }
            Err(DecodeError::Invalid(_)) => {
                let announced = announced_type(text);
                return self
                    .refuse(from, RefusalReason::Invalid, size, announced)
                    .await;
            }
        };

        let message_type = envelope.message.type_name();
        if !may_send(from, message_type) {
            return self
                .refuse(
                    from,
                    RefusalReason::NotAllowed,
                    size,
                    Some(message_type.into()),
                )
                .await;
        }

        // `id` et `time` viennent du bus, jamais de l'émetteur.
        envelope.id = Some(format!("m-{:06}", self.next_message));
        envelope.time = Some(now());
        let out = match envelope.to_line() {
            Ok(out) => out,
            Err(_) => {
                return self
                    .refuse(
                        from,
                        RefusalReason::TooLarge,
                        size,
                        Some(message_type.into()),
                    )
                    .await
            }
        };
        self.next_message += 1;

        self.journal(JournalEntry::Accepted { from, envelope })
            .await?;
        self.deliver(conn, message_type, out.into()).await
    }

    async fn deliver(
        &mut self,
        sender: ConnId,
        message_type: &str,
        line: Arc<str>,
    ) -> io::Result<()> {
        let mut slow = Vec::new();
        for (id, c) in &self.connections {
            if *id == sender || !may_read(c.component, message_type) {
                continue;
            }
            if let Err(mpsc::error::TrySendError::Full(_)) = c.outbox.try_send(line.clone()) {
                slow.push(*id);
            }
        }
        for id in slow {
            self.drop_connection(id, DisconnectReason::SlowReader)
                .await?;
        }
        Ok(())
    }

    async fn drop_connection(&mut self, conn: ConnId, reason: DisconnectReason) -> io::Result<()> {
        let Some(mut c) = self.connections.remove(&conn) else {
            return Ok(());
        };
        if let Some(kill) = c.kill.take() {
            let _ = kill.send(());
        }
        self.journal(JournalEntry::Disconnected {
            time: now(),
            component: c.component,
            reason,
        })
        .await
    }

    async fn refuse(
        &mut self,
        from: Component,
        reason: RefusalReason,
        bytes: usize,
        message_type: Option<String>,
    ) -> io::Result<()> {
        self.journal(JournalEntry::Refused {
            time: now(),
            from,
            reason,
            bytes,
            message_type,
        })
        .await
    }
}

/// Type annoncé par une ligne invalide, s'il fait partie du contrat.
/// Rien d'autre de la ligne n'est gardé.
fn announced_type(text: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let t = value.get("type")?.as_str()?;
    MESSAGE_TYPES.contains(&t).then(|| t.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn lines(input: &[u8], max: usize) -> Vec<Result<Vec<u8>, usize>> {
        let mut reader = BufReader::with_capacity(4, input);
        let mut out = Vec::new();
        while let Some(line) = read_capped_line(&mut reader, max).await.unwrap() {
            out.push(match line {
                Line::Complete(b) => Ok(b),
                Line::TooLarge(n) => Err(n),
            });
        }
        out
    }

    #[tokio::test]
    async fn capped_reader_splits_lines() {
        assert_eq!(
            lines(b"ab\ncd\n", 10).await,
            vec![Ok(b"ab".to_vec()), Ok(b"cd".to_vec())]
        );
    }

    #[tokio::test]
    async fn capped_reader_drops_long_line_and_resyncs() {
        assert_eq!(
            lines(b"0123456789abc\nok\n", 10).await,
            vec![Err(13), Ok(b"ok".to_vec())]
        );
    }

    #[tokio::test]
    async fn capped_reader_accepts_exact_size_and_last_line_without_newline() {
        assert_eq!(
            lines(b"0123456789\nend", 10).await,
            vec![Ok(b"0123456789".to_vec()), Ok(b"end".to_vec())]
        );
    }

    #[test]
    fn announced_type_keeps_only_contract_types() {
        assert_eq!(
            announced_type(r#"{"type":"pivot","x":1}"#),
            Some("pivot".into())
        );
        assert_eq!(announced_type(r#"{"type":"rm -rf /"}"#), None);
        assert_eq!(announced_type("pas du json"), None);
    }
}
