//! Gerçek TCP + gerçek mTLS üzerinden uçtan uca taşıma testi.

use std::path::PathBuf;
use std::time::Duration;

use ghostclock_link::{client_config, send_once, serve, server_config, spawn_sender};
use ghostclock_link::{FabricEvent, Message, TlsPaths};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

struct Pki {
    dir: PathBuf,
    ca: rcgen::Certificate,
    ca_key: KeyPair,
}

impl Pki {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("gc-mtls-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = params.self_signed(&ca_key).unwrap();
        std::fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
        Self { dir, ca, ca_key }
    }

    fn issue(&self, name: &str) -> TlsPaths {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&key, &self.ca, &self.ca_key)
            .unwrap();
        let paths = TlsPaths {
            ca: self.dir.join("ca.pem"),
            cert: self.dir.join(format!("{name}.pem")),
            key: self.dir.join(format!("{name}.key")),
        };
        std::fs::write(&paths.cert, cert.pem()).unwrap();
        std::fs::write(&paths.key, key.serialize_pem()).unwrap();
        paths
    }
}

fn message(source: &str) -> Message {
    Message::Fabric(FabricEvent {
        source: source.into(),
        switch: "leaf-1".into(),
        kind: "link-flap".into(),
    })
}

async fn start(pki: &Pki) -> (String, mpsc::Receiver<Message>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, rx) = mpsc::channel(8);
    let config = server_config(&pki.issue("correlator")).unwrap();
    tokio::spawn(serve(listener, config, tx));
    (addr, rx)
}

async fn recv(rx: &mut mpsc::Receiver<Message>) -> Option<Message> {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .ok()
        .flatten()
}

#[tokio::test]
async fn delivers_messages_that_match_the_certificate_identity() {
    let pki = Pki::new("ok");
    let (addr, mut rx) = start(&pki).await;
    let config = client_config(&pki.issue("node-1")).unwrap();
    let tx = spawn_sender(addr, "correlator".into(), config).unwrap();
    tx.send(message("node-1")).await.unwrap();
    assert_eq!(recv(&mut rx).await, Some(message("node-1")));
}

#[tokio::test]
async fn rejects_impersonation_of_another_node() {
    let pki = Pki::new("spoof");
    let (addr, mut rx) = start(&pki).await;
    let config = client_config(&pki.issue("node-1")).unwrap();
    let tx = spawn_sender(addr, "correlator".into(), config).unwrap();
    tx.send(message("node-2")).await.unwrap();
    assert_eq!(recv(&mut rx).await, None);
}

#[tokio::test]
async fn rejects_certificates_from_a_foreign_ca() {
    let pki = Pki::new("own");
    let foreign = Pki::new("foreign");
    let (addr, mut rx) = start(&pki).await;
    let mut paths = foreign.issue("node-1");
    paths.ca = pki.dir.join("ca.pem");
    let tx = spawn_sender(addr, "correlator".into(), client_config(&paths).unwrap()).unwrap();
    tx.send(message("node-1")).await.unwrap();
    assert_eq!(recv(&mut rx).await, None);
}

const ONCE_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn send_once_delivers_before_returning_and_checks_identity() {
    let pki = Pki::new("once");
    let (addr, mut rx) = start(&pki).await;
    let config = client_config(&pki.issue("node-1")).unwrap();

    send_once(
        &addr,
        "correlator",
        config.clone(),
        &message("node-1"),
        ONCE_TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(recv(&mut rx).await, Some(message("node-1")));

    // Sunucu kimlik uyuşmazlığında bağlantıyı sessizce kapatır; ileti işlenmez.
    let _ = send_once(
        &addr,
        "correlator",
        config,
        &message("node-2"),
        ONCE_TIMEOUT,
    )
    .await;
    assert_eq!(recv(&mut rx).await, None);
}

#[tokio::test]
async fn send_once_reports_a_rejected_certificate() {
    let pki = Pki::new("once-own");
    let foreign = Pki::new("once-foreign");
    let (addr, mut rx) = start(&pki).await;
    let mut paths = foreign.issue("node-1");
    paths.ca = pki.dir.join("ca.pem");
    let result = send_once(
        &addr,
        "correlator",
        client_config(&paths).unwrap(),
        &message("node-1"),
        ONCE_TIMEOUT,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(recv(&mut rx).await, None);
}

#[tokio::test]
async fn send_once_times_out_against_a_silent_server() {
    let pki = Pki::new("once-silent");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let result = send_once(
        &addr,
        "correlator",
        client_config(&pki.issue("node-1")).unwrap(),
        &message("node-1"),
        Duration::from_millis(300),
    )
    .await;
    assert!(result.is_err());
}
