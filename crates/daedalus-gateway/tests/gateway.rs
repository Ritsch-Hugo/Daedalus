//! Gateway de bout en bout : un faux bus, un faux web-01 (serveur SSH qui
//! répète ce qu'il reçoit) et un client SSH qui joue l'attaquant.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use daedalus_gateway::config::Config;
use daedalus_gateway::{serve, Shared};
use daedalus_types::{CloseReason, Envelope, Message, Order};
use russh::client;
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, ChannelMsg, MethodKind, MethodSet};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::mpsc;

// ---------- faux bus ----------

struct FakeBus {
    seen: Arc<Mutex<Vec<Envelope>>>,
    to_gateway: mpsc::UnboundedSender<String>,
    cut: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

impl FakeBus {
    fn start(path: &Path) -> Self {
        let listener = UnixListener::bind(path).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let (cut_tx, mut cut_rx) = tokio::sync::oneshot::channel::<()>();
        let seen2 = seen.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let writer = tokio::spawn(async move {
                while let Some(line) = rx.recv().await {
                    w.write_all(line.as_bytes()).await.unwrap();
                    w.write_all(b"\n").await.unwrap();
                }
            });
            let mut lines = BufReader::new(r).lines();
            loop {
                tokio::select! {
                    line = lines.next_line() => match line.unwrap() {
                        Some(line) => seen2
                            .lock()
                            .unwrap()
                            .push(Envelope::from_line(&line).unwrap()),
                        None => break,
                    },
                    _ = &mut cut_rx => break,
                }
            }
            // Les deux moitiés de la liaison tombent : le bus a disparu.
            writer.abort();
        });
        FakeBus {
            seen,
            to_gateway: tx,
            cut: Mutex::new(Some(cut_tx)),
        }
    }

    /// Coupe la liaison, comme si le bus s'arrêtait.
    fn cut(&self) {
        if let Some(tx) = self.cut.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }

    fn types(&self) -> Vec<&'static str> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.message.type_name())
            .collect()
    }

    fn find(&self, type_name: &str) -> Option<Envelope> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.message.type_name() == type_name)
            .cloned()
    }

    async fn wait_for(&self, type_name: &str) -> Envelope {
        for _ in 0..250 {
            if let Some(e) = self.find(type_name) {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("message {type_name} jamais reçu, vu : {:?}", self.types());
    }
}

// ---------- faux web-01 ----------

#[derive(Clone)]
struct Backend;

impl server::Server for Backend {
    type Handler = Backend;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Backend {
        Backend
    }
}

impl server::Handler for Backend {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == "backend-pw" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _c: u32,
        _r: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"web-01$ ".to_vec())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let out = format!("ran {}\n", String::from_utf8_lossy(data));
        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // « flood » : web-01 envoie beaucoup de sortie d'un coup.
        if data.starts_with(b"flood") {
            for _ in 0..256 {
                session.data(channel, vec![b'x'; 32 * 1024])?;
            }
            return Ok(());
        }
        session.data(channel, data.to_vec())
    }
}

fn keygen(path: &Path) {
    let status = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path)
        .status()
        .expect("ssh-keygen introuvable");
    assert!(status.success());
}

async fn start_backend(dir: &Path) -> std::net::SocketAddr {
    let key_path = dir.join("backend_key");
    keygen(&key_path);
    let config = server::Config {
        keys: vec![russh::keys::load_secret_key(&key_path, None).unwrap()],
        methods: MethodSet::from(&[MethodKind::Password][..]),
        auth_rejection_time: Duration::from_millis(0),
        ..Default::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut backend = Backend;
        let _ = backend.run_on_socket(Arc::new(config), &listener).await;
    });
    addr
}

// ---------- gateway + attaquant ----------

struct Env {
    _dir: tempfile::TempDir,
    bus: FakeBus,
    gateway: std::net::SocketAddr,
    recordings: std::path::PathBuf,
}

async fn start_env(limits: &str) -> Env {
    start_env_with(limits, false).await
}

/// `wrong_host_key` : la config attend une autre clé d'hôte que celle de web-01.
async fn start_env_with(limits: &str, wrong_host_key: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    std::fs::write(p.join("salt"), "sel-de-test-0123456789abcdef").unwrap();
    std::fs::write(p.join("accounts"), "admin:pw-attaquant\n").unwrap();
    std::fs::write(p.join("backend_pw"), "backend-pw\n").unwrap();
    keygen(&p.join("host_key"));
    keygen(&p.join("other_key"));
    let bus = FakeBus::start(&p.join("bus.sock"));
    let backend = start_backend(p).await;

    let text = format!(
        r#"
listen = "127.0.0.1:0"
host_key_file = "{d}/host_key"
bus_socket = "{d}/bus.sock"
salt_file = "{d}/salt"
accounts_file = "{d}/accounts"
recording_dir = "{d}/rec"
entry_node = "web-01"
mode = "rules"
[backend]
addr = "{backend}"
user = "root"
host_public_key_file = "{pub_key}"
password_file = "{d}/backend_pw"
[limits]
{limits}
"#,
        d = p.display(),
        pub_key = p
            .join(if wrong_host_key {
                "other_key.pub"
            } else {
                "backend_key.pub"
            })
            .display()
    );
    let shared = Shared::new(Config::parse(&text).unwrap()).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway = listener.local_addr().unwrap();
    tokio::spawn(serve(shared, listener));
    Env {
        recordings: p.join("rec"),
        _dir: dir,
        bus,
        gateway,
    }
}

struct Attacker;

impl client::Handler for Attacker {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn connect(env: &Env) -> client::Handle<Attacker> {
    client::connect(Arc::new(client::Config::default()), env.gateway, Attacker)
        .await
        .unwrap()
}

async fn login(env: &Env) -> client::Handle<Attacker> {
    let mut h = connect(env).await;
    assert!(h
        .authenticate_password("admin", "pw-attaquant")
        .await
        .unwrap()
        .success());
    h
}

async fn read_until(channel: &mut Channel<client::Msg>, needle: &str) -> String {
    let mut got = String::new();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(msg) = channel.wait().await {
            if let ChannelMsg::Data { data } = msg {
                got.push_str(&String::from_utf8_lossy(&data));
                if got.contains(needle) {
                    return;
                }
            }
        }
    })
    .await;
    assert!(result.is_ok() && got.contains(needle), "reçu : {got:?}");
    got
}

async fn shell(h: &client::Handle<Attacker>) -> Channel<client::Msg> {
    let mut ch = h.channel_open_session().await.unwrap();
    ch.request_pty(false, "xterm", 100, 30, 0, 0, &[])
        .await
        .unwrap();
    ch.request_shell(true).await.unwrap();
    read_until(&mut ch, "web-01$ ").await;
    ch
}

// ---------- tests ----------

#[tokio::test]
async fn relays_keystrokes_and_captures_them() {
    let env = start_env("").await;
    let h = login(&env).await;
    let mut ch = shell(&h).await;

    ch.data_bytes(b"ls -la\r".to_vec()).await.unwrap();
    read_until(&mut ch, "ls -la").await;
    ch.data_bytes(b"echo \x1b[31mrouge\r".to_vec())
        .await
        .unwrap();
    read_until(&mut ch, "rouge").await;
    ch.eof().await.unwrap();
    ch.close().await.unwrap();
    drop(h);

    let closed = env.bus.wait_for("session_closed").await;
    let types = env.bus.types();
    assert_eq!(types.first(), Some(&"session_opened"));
    assert_eq!(types.last(), Some(&"session_closed"));

    // session_opened : adresse pseudonymisée, jamais en clair, ni mot de passe.
    let opened = env.bus.find("session_opened").unwrap();
    let json = serde_json::to_string(&opened).unwrap();
    assert!(json.contains("\"source_pseudo\":\"ip-"), "{json}");
    assert!(!json.contains("127.0.0.1"), "{json}");
    assert!(!json.contains("pw-attaquant"), "{json}");
    assert!(json.contains("\"username\":\"admin\""));
    assert!(json.contains("\"entry_node\":\"web-01\""));

    // Chaque ligne validée arrive sur le bus, ANSI échappé.
    let lines: Vec<String> = env
        .bus
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.message.type_name() == "session_input")
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("\"line\":\"ls -la\""));
    assert!(lines[1].contains("echo \\\\x1b[31mrouge"), "{}", lines[1]);

    // Même session sur tous les messages.
    let id = &closed.session_id;
    assert!(env
        .bus
        .seen
        .lock()
        .unwrap()
        .iter()
        .all(|e| &e.session_id == id));
    match closed.message {
        Message::SessionClosed(c) => assert_eq!(c.reason, CloseReason::Disconnect),
        other => panic!("{other:?}"),
    }

    // Enregistrement : présent, sans octet ESC brut, avec ce qui a été tapé.
    let cast = std::fs::read(env.recordings.join(format!("{id}.cast"))).unwrap();
    assert!(!cast.contains(&0x1b));
    let text = String::from_utf8_lossy(&cast);
    assert!(
        text.contains("ls -la") && text.contains("web-01$"),
        "{text}"
    );
}

#[tokio::test]
async fn exec_command_is_captured_and_relayed() {
    let env = start_env("").await;
    let h = login(&env).await;
    let mut ch = h.channel_open_session().await.unwrap();
    ch.exec(true, "id -u").await.unwrap();
    read_until(&mut ch, "ran id -u").await;

    let input = env.bus.wait_for("session_input").await;
    assert!(serde_json::to_string(&input)
        .unwrap()
        .contains("\"line\":\"id -u\""));
}

#[tokio::test]
async fn wrong_password_is_rejected_and_nothing_is_emitted() {
    let env = start_env("").await;
    let mut h = connect(&env).await;
    assert!(!h
        .authenticate_password("admin", "mauvais")
        .await
        .unwrap()
        .success());
    assert!(!h
        .authenticate_password("root", "pw-attaquant")
        .await
        .unwrap()
        .success());
    // Après deux échecs, le bon couple passe toujours : l'attaquant peut réessayer.
    assert!(h
        .authenticate_password("admin", "pw-attaquant")
        .await
        .unwrap()
        .success());
    // Seul le succès final ouvre une session : les échecs n'ont rien émis.
    env.bus.wait_for("session_opened").await;
    assert_eq!(env.bus.types(), vec!["session_opened"]);
}

#[tokio::test]
async fn kill_order_closes_the_session() {
    let env = start_env("").await;
    let h = login(&env).await;
    let mut ch = shell(&h).await;
    let opened = env.bus.wait_for("session_opened").await;

    let kill = Envelope::new(&opened.session_id, Message::Order(Order::Kill {}));
    env.bus.to_gateway.send(kill.to_line().unwrap()).unwrap();

    let closed = env.bus.wait_for("session_closed").await;
    match closed.message {
        Message::SessionClosed(c) => assert_eq!(c.reason, CloseReason::Killed),
        other => panic!("{other:?}"),
    }
    // Le canal de l'attaquant est bien fermé.
    let end = tokio::time::timeout(Duration::from_secs(5), async {
        while ch.wait().await.is_some() {}
    })
    .await;
    assert!(end.is_ok());
}

#[tokio::test]
async fn session_over_its_maximum_duration_is_closed_with_timeout() {
    let env = start_env("max_session_secs = 1").await;
    let h = login(&env).await;
    let _ch = shell(&h).await;
    let closed = env.bus.wait_for("session_closed").await;
    match closed.message {
        Message::SessionClosed(c) => assert_eq!(c.reason, CloseReason::Timeout),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn port_forwarding_is_refused() {
    let env = start_env("").await;
    let h = login(&env).await;
    let forwarded = h
        .channel_open_direct_tcpip("127.0.0.1", 22, "127.0.0.1", 40000)
        .await;
    assert!(forwarded.is_err());
}

#[tokio::test]
async fn session_limit_is_enforced() {
    let env = start_env("max_sessions = 1").await;
    let _first = login(&env).await;
    let mut second = connect(&env).await;
    assert!(!second
        .authenticate_password("admin", "pw-attaquant")
        .await
        .unwrap()
        .success());
}

/// Le vrai client OpenSSH, pas seulement `russh` : même négociation et mêmes
/// nouvelles tentatives qu'un attaquant réel.
#[tokio::test]
async fn real_openssh_client_can_log_in_and_run_a_command() {
    use std::os::unix::fs::PermissionsExt;

    if std::process::Command::new("ssh")
        .arg("-V")
        .output()
        .is_err()
    {
        eprintln!("client ssh absent : test ignoré");
        return;
    }
    let env = start_env("").await;
    let askpass = env._dir.path().join("askpass.sh");
    std::fs::write(&askpass, "#!/bin/sh\necho pw-attaquant\n").unwrap();
    std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).unwrap();

    let output = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::process::Command::new("ssh")
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "PreferredAuthentications=password",
                "-o",
                "PubkeyAuthentication=no",
                "-p",
                &env.gateway.port().to_string(),
                "admin@127.0.0.1",
                "whoami",
            ])
            .env("SSH_ASKPASS", &askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env_remove("DISPLAY")
            .output(),
    )
    .await
    .expect("ssh a dépassé le délai")
    .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ran whoami"),
        "{stdout} / {}",
        String::from_utf8_lossy(&output.stderr)
    );
    env.bus.wait_for("session_closed").await;
    assert_eq!(env.bus.types().first(), Some(&"session_opened"));
}

#[tokio::test]
async fn wrong_backend_host_key_means_no_credentials_are_sent() {
    // La config attend une autre clé que celle de web-01 : la gateway ne doit
    // pas s'authentifier auprès de lui, donc l'attaquant n'obtient pas de shell.
    let env = start_env_with("", true).await;
    let h = login(&env).await;
    let mut ch = h.channel_open_session().await.unwrap();
    ch.request_shell(true).await.unwrap();
    let got = read_until(&mut ch, "Connection closed").await;
    assert!(!got.contains("web-01$"), "{got}");
    let closed = env.bus.wait_for("session_closed").await;
    assert_eq!(
        closed.session_id,
        env.bus.find("session_opened").unwrap().session_id
    );
}

#[tokio::test]
async fn unterminated_line_is_still_captured_when_the_client_leaves() {
    let env = start_env("").await;
    let h = login(&env).await;
    let mut ch = shell(&h).await;
    ch.data_bytes(b"rm -rf /tmp/x".to_vec()).await.unwrap();
    read_until(&mut ch, "rm -rf /tmp/x").await;
    // Le client part sans avoir appuyé sur Entrée.
    ch.eof().await.unwrap();
    ch.close().await.unwrap();
    env.bus.wait_for("session_closed").await;

    let lines: Vec<String> = env
        .bus
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.message.type_name() == "session_input")
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("\"line\":\"rm -rf /tmp/x\""),
        "{}",
        lines[0]
    );
    // La ligne est partie avant la fin de session.
    assert_eq!(env.bus.types().last(), Some(&"session_closed"));
}

#[tokio::test]
async fn backspace_is_kept_when_there_is_no_terminal() {
    // Sans terminal, la machine reçoit l'octet 0x7f tel quel : le journal ne
    // doit pas montrer une ligne « propre » que la machine n'a pas lue.
    let env = start_env("").await;
    let h = login(&env).await;
    let mut ch = h.channel_open_session().await.unwrap();
    ch.request_shell(true).await.unwrap();
    read_until(&mut ch, "web-01$ ").await;
    ch.data_bytes(b"lss\x7f\r".to_vec()).await.unwrap();
    let line = env.bus.wait_for("session_input").await;
    assert!(serde_json::to_string(&line).unwrap().contains("lss\\\\x7f"));
}

#[tokio::test]
async fn backspace_is_applied_with_a_terminal() {
    let env = start_env("").await;
    let h = login(&env).await;
    let ch = shell(&h).await; // demande un terminal
    ch.data_bytes(b"lss\x7f\r".to_vec()).await.unwrap();
    let line = env.bus.wait_for("session_input").await;
    assert!(serde_json::to_string(&line)
        .unwrap()
        .contains("\"line\":\"ls\""));
}

#[tokio::test]
async fn login_without_opening_a_shell_does_not_hold_a_slot_forever() {
    let env = start_env("setup_secs = 1\nmax_sessions = 1").await;
    let _idle = login(&env).await; // s'authentifie puis ne fait rien
    let closed = env.bus.wait_for("session_closed").await;
    match closed.message {
        Message::SessionClosed(c) => assert_eq!(c.reason, CloseReason::Timeout),
        other => panic!("{other:?}"),
    }
    // La place est rendue : un autre attaquant peut entrer.
    let mut second = connect(&env).await;
    assert!(second
        .authenticate_password("admin", "pw-attaquant")
        .await
        .unwrap()
        .success());
}

#[tokio::test]
async fn losing_the_bus_stops_running_sessions_and_refuses_new_ones() {
    let env = start_env("").await;
    let h = login(&env).await;
    let mut ch = shell(&h).await;
    env.bus.cut();

    // La session en cours est coupée : plus rien n'est capturé.
    let end = tokio::time::timeout(Duration::from_secs(5), async {
        while ch.wait().await.is_some() {}
    })
    .await;
    assert!(end.is_ok(), "la session est restée ouverte sans bus");

    // Et personne de nouveau n'entre sans trace.
    let mut second = connect(&env).await;
    assert!(!second
        .authenticate_password("admin", "pw-attaquant")
        .await
        .unwrap()
        .success());
}

#[tokio::test]
async fn kill_still_works_when_the_client_stopped_reading() {
    // L'attaquant ne lit plus pendant que web-01 envoie 8 Mio : la gateway se
    // bloque en écrivant vers lui. L'ordre kill doit quand même fermer la session.
    let env = start_env("").await;
    let h = login(&env).await;
    let ch = shell(&h).await;
    ch.data_bytes(b"flood\r".to_vec()).await.unwrap();
    // On ne lit plus : la fenêtre du client se remplit et la gateway attend.
    tokio::time::sleep(Duration::from_secs(1)).await;

    let opened = env.bus.wait_for("session_opened").await;
    let kill = Envelope::new(&opened.session_id, Message::Order(Order::Kill {}));
    env.bus.to_gateway.send(kill.to_line().unwrap()).unwrap();

    let closed = tokio::time::timeout(Duration::from_secs(8), env.bus.wait_for("session_closed"))
        .await
        .expect("session_closed jamais émis : la session est restée bloquée");
    match closed.message {
        Message::SessionClosed(c) => assert_eq!(c.reason, CloseReason::Killed),
        other => panic!("{other:?}"),
    }
    // Preuve que le test n'est pas vide : la gateway n'avait pas fini de relayer
    // les 8 Mio (elle était bloquée en écriture), donc l'enregistrement est incomplet.
    let cast = std::fs::metadata(env.recordings.join(format!("{}.cast", closed.session_id)))
        .unwrap()
        .len();
    assert!(
        cast < 7_000_000,
        "tout a été relayé ({cast} octets) : pas de blocage simulé"
    );
}

#[tokio::test]
async fn recording_directory_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let env = start_env("").await;
    let mode = std::fs::metadata(&env.recordings)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "dossier lisible par d'autres : {mode:o}");
}

// ---------- limites de connexions, avant l'authentification ----------

/// Connexion TCP brute : le serveur SSH envoie sa bannière dès l'ouverture.
async fn raw_connect(env: &Env) -> tokio::net::TcpStream {
    tokio::net::TcpStream::connect(env.gateway).await.unwrap()
}

/// Vrai si le serveur a envoyé sa bannière SSH (connexion admise).
async fn got_banner(stream: &mut tokio::net::TcpStream) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => buf[..n].starts_with(b"SSH-"),
        _ => false,
    }
}

/// Vrai si le serveur ferme la connexion dans le délai donné.
async fn is_closed_within(stream: &mut tokio::net::TcpStream, secs: u64) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 256];
    tokio::time::timeout(Duration::from_secs(secs), async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn too_many_connections_from_one_address_are_closed_unread() {
    let env = start_env("max_connections_per_ip = 2").await;
    let mut a = raw_connect(&env).await;
    let mut b = raw_connect(&env).await;
    assert!(got_banner(&mut a).await && got_banner(&mut b).await);

    // La troisième n'obtient rien : le serveur ferme sans même saluer.
    let mut third = raw_connect(&env).await;
    assert!(!got_banner(&mut third).await);

    // Une place libérée est de nouveau disponible.
    drop(a);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut fourth = raw_connect(&env).await;
    assert!(got_banner(&mut fourth).await);
}

#[tokio::test]
async fn global_connection_limit_applies_to_everyone() {
    let env = start_env("max_connections = 2").await;
    let mut a = raw_connect(&env).await;
    let mut b = raw_connect(&env).await;
    assert!(got_banner(&mut a).await && got_banner(&mut b).await);
    let mut third = raw_connect(&env).await;
    assert!(!got_banner(&mut third).await);
}

#[tokio::test]
async fn silent_connection_is_cut_after_the_login_grace() {
    let env = start_env("login_grace_secs = 1").await;
    let mut silent = raw_connect(&env).await;
    assert!(got_banner(&mut silent).await);
    // Il n'envoie rien : coupé peu après 1 s.
    assert!(is_closed_within(&mut silent, 4).await);
}

#[tokio::test]
async fn connection_that_never_finishes_the_ssh_version_is_cut() {
    use tokio::io::AsyncWriteExt;
    let env = start_env("login_grace_secs = 1").await;
    let mut slow = raw_connect(&env).await;
    // Il envoie un morceau de sa version SSH, sans jamais la finir.
    slow.write_all(b"SSH-2.0-len").await.unwrap();
    assert!(is_closed_within(&mut slow, 4).await);
}

#[tokio::test]
async fn authenticated_session_outlives_the_login_grace() {
    let env = start_env("login_grace_secs = 1").await;
    let h = login(&env).await;
    let mut ch = shell(&h).await;
    tokio::time::sleep(Duration::from_secs(2)).await; // bien au-delà du délai
    ch.data_bytes(b"encore la\r".to_vec()).await.unwrap();
    read_until(&mut ch, "encore la").await;
}

#[tokio::test]
async fn flood_of_unfinished_connections_does_not_lock_out_a_legitimate_client() {
    // Un attaquant remplit sa part (5 par adresse par défaut) : cela ne doit
    // pas empêcher de servir d'autres adresses. Ici tout vient de 127.0.0.1,
    // donc on règle la limite globale plus haut que la limite par adresse.
    let env = start_env("max_connections = 50\nmax_connections_per_ip = 3").await;
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut s = raw_connect(&env).await;
        assert!(got_banner(&mut s).await);
        held.push(s);
    }
    // Les suivantes sont refusées, sans consommer la gateway ni la bloquer.
    for _ in 0..20 {
        let mut s = raw_connect(&env).await;
        assert!(!got_banner(&mut s).await);
    }
    assert_eq!(held.len(), 3);
}

#[tokio::test]
async fn connection_is_cut_shortly_after_the_session_ends() {
    // Sans cela, un client pourrait garder la connexion (et sa place) ouverte
    // indéfiniment après la fin de sa session, en envoyant des paquets de maintien.
    let env = start_env("linger_secs = 1").await;
    let h = login(&env).await;
    let ch = shell(&h).await;
    ch.close().await.unwrap();
    env.bus.wait_for("session_closed").await;

    // On ne ferme pas la connexion nous-mêmes : c'est la gateway qui doit le faire.
    let cut = tokio::time::timeout(Duration::from_secs(6), async {
        while !h.is_closed() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        cut.is_ok(),
        "la connexion est restée ouverte après la session"
    );
}

#[tokio::test]
async fn output_of_a_command_still_arrives_before_the_delayed_cut() {
    // Le délai de maintien existe pour ne pas perdre la sortie d'une commande.
    let env = start_env("linger_secs = 3").await;
    let h = login(&env).await;
    let mut ch = h.channel_open_session().await.unwrap();
    ch.exec(true, "uname").await.unwrap();
    read_until(&mut ch, "ran uname").await;
}

#[tokio::test]
async fn slot_is_freed_even_when_the_client_stopped_reading_and_ignores_disconnect() {
    // Le client ne lit plus pendant que web-01 envoie 8 Mio : la gateway est
    // bloquée en écriture, donc un message de déconnexion russh ne partirait
    // jamais. Après kill, le socket doit être coupé quand même, et la place
    // (une seule connexion autorisée par adresse) rendue.
    let env = start_env("max_connections_per_ip = 1\nlinger_secs = 1").await;
    let h = login(&env).await;
    let ch = shell(&h).await;
    ch.data_bytes(b"flood\r".to_vec()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await; // le client ne lit pas

    let opened = env.bus.wait_for("session_opened").await;
    let kill = Envelope::new(&opened.session_id, Message::Order(Order::Kill {}));
    env.bus.to_gateway.send(kill.to_line().unwrap()).unwrap();
    env.bus.wait_for("session_closed").await;

    // On garde `h` et `ch` : le client ne ferme rien. La place doit se libérer.
    let mut freed = false;
    for _ in 0..40 {
        let mut probe = raw_connect(&env).await;
        if got_banner(&mut probe).await {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(freed, "la place d'admission est restée prise");
    drop((h, ch));
}
