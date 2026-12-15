//! Client minimal pour les composants : envoyer et recevoir des enveloppes.

use std::io;
use std::path::Path;

use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf,
};
use tokio::net::UnixStream;

use daedalus_types::Envelope;

pub struct Client<S> {
    reader: BufReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
    line: String,
}

impl Client<UnixStream> {
    /// Se connecte au socket du bus. L'identité est celle du compte Linux
    /// qui exécute le processus.
    pub async fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self::new(UnixStream::connect(path).await?))
    }
}

impl<S: AsyncRead + AsyncWrite> Client<S> {
    pub fn new(stream: S) -> Self {
        let (r, w) = tokio::io::split(stream);
        Client {
            reader: BufReader::new(r),
            writer: w,
            line: String::new(),
        }
    }

    /// Envoie une enveloppe. `id` et `time` sont ignorés : le bus les pose.
    pub async fn send(&mut self, envelope: &Envelope) -> io::Result<()> {
        let line = envelope
            .to_line()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.write_all(b"\n").await?;
        self.writer.flush().await
    }

    /// Prochaine enveloppe reçue, `None` si le bus a fermé la connexion.
    pub async fn recv(&mut self) -> io::Result<Option<Envelope>> {
        self.line.clear();
        if self.reader.read_line(&mut self.line).await? == 0 {
            return Ok(None);
        }
        Envelope::from_line(self.line.trim_end_matches(['\n', '\r']))
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}
