//! Enregistrement d'une session au format asciicast v2 (une ligne JSON par
//! événement), lisible par `asciinema play`.
//!
//! Le flux enregistré est du texte d'attaquant. Il reste sur l'hôte, dans un
//! fichier en ajout seul. Les octets de contrôle sont échappés par le JSON
//! (`\u001b`), donc le fichier ne contient jamais de séquence ANSI brute.

use std::fmt;
use std::io::{self, Write};
use std::time::Instant;

use serde_json::json;

/// Sens d'un événement, tel qu'écrit dans le fichier asciicast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Ce que tape l'attaquant (`i`).
    Input,
    /// Ce que la machine renvoie (`o`).
    Output,
}

impl Direction {
    fn code(self) -> &'static str {
        match self {
            Direction::Input => "i",
            Direction::Output => "o",
        }
    }
}

#[derive(Debug)]
pub enum RecordError {
    Io(io::Error),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordError::Io(e) => write!(f, "écriture de l'enregistrement impossible : {e}"),
        }
    }
}

impl std::error::Error for RecordError {}

impl From<io::Error> for RecordError {
    fn from(e: io::Error) -> Self {
        RecordError::Io(e)
    }
}

/// Écrit les événements d'une session. Plafonné en taille : au-delà de
/// `max_bytes`, les événements suivants sont ignorés (pas d'erreur, la
/// session continue).
pub struct Recorder<W: Write> {
    out: W,
    start: Instant,
    written: u64,
    max_bytes: u64,
    full: bool,
}

impl<W: Write> Recorder<W> {
    /// Écrit l'en-tête. `timestamp` est en secondes Unix (début de session).
    pub fn new(
        mut out: W,
        width: u32,
        height: u32,
        timestamp: u64,
        max_bytes: u64,
    ) -> Result<Self, RecordError> {
        let header = json!({
            "version": 2,
            "width": width,
            "height": height,
            "timestamp": timestamp,
        });
        let line = format!("{header}\n");
        out.write_all(line.as_bytes())?;
        Ok(Self {
            out,
            start: Instant::now(),
            written: line.len() as u64,
            max_bytes,
            full: false,
        })
    }

    /// Ajoute un événement. Les octets non UTF-8 sont remplacés (U+FFFD).
    pub fn event(&mut self, direction: Direction, data: &[u8]) -> Result<(), RecordError> {
        if self.full {
            return Ok(());
        }
        let text = String::from_utf8_lossy(data);
        let elapsed = self.start.elapsed().as_secs_f64();
        let line = format!("{}\n", json!([elapsed, direction.code(), text]));
        if self.written + line.len() as u64 > self.max_bytes {
            self.full = true;
            return Ok(());
        }
        self.out.write_all(line.as_bytes())?;
        self.written += line.len() as u64;
        Ok(())
    }

    /// Vrai si le plafond de taille a été atteint.
    pub fn is_full(&self) -> bool {
        self.full
    }

    pub fn flush(&mut self) -> Result<(), RecordError> {
        self.out.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(buf: &[u8]) -> Vec<serde_json::Value> {
        std::str::from_utf8(buf)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn writes_header_then_events() {
        let mut buf = Vec::new();
        {
            let mut r = Recorder::new(&mut buf, 80, 24, 1_700_000_000, 10_000).unwrap();
            r.event(Direction::Input, b"ls\r").unwrap();
            r.event(Direction::Output, b"a b\r\n").unwrap();
        }
        let v = lines(&buf);
        assert_eq!(v[0]["version"], 2);
        assert_eq!(v[0]["width"], 80);
        assert_eq!(v[1][1], "i");
        assert_eq!(v[1][2], "ls\r");
        assert_eq!(v[2][1], "o");
    }

    #[test]
    fn raw_escape_bytes_never_reach_the_file() {
        let mut buf = Vec::new();
        {
            let mut r = Recorder::new(&mut buf, 80, 24, 0, 10_000).unwrap();
            r.event(Direction::Output, b"\x1b[31mred\x1b[0m").unwrap();
        }
        assert!(!buf.contains(&0x1b));
        assert!(std::str::from_utf8(&buf).unwrap().contains("\\u001b"));
    }

    #[test]
    fn size_cap_stops_recording_without_error() {
        let mut buf = Vec::new();
        let full = {
            let mut r = Recorder::new(&mut buf, 80, 24, 0, 150).unwrap();
            for _ in 0..50 {
                r.event(Direction::Input, b"aaaaaaaaaa").unwrap();
            }
            r.is_full()
        };
        assert!(full);
        assert!(buf.len() <= 150);
    }

    #[test]
    fn invalid_utf8_does_not_fail() {
        let mut buf = Vec::new();
        let mut r = Recorder::new(&mut buf, 80, 24, 0, 10_000).unwrap();
        assert!(r.event(Direction::Input, b"\xff\xfe").is_ok());
    }

    #[test]
    fn write_error_is_returned_not_panicked() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("disque plein"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(Recorder::new(Broken, 80, 24, 0, 1000).is_err());
    }
}
