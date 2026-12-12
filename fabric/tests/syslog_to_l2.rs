//! Gerçek UDP syslog -> sınıflandırıcı -> gerçek mTLS -> L2 sunucusu.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ghostclock_fabric::collector;
use ghostclock_fabric::config::Config;
use ghostclock_fabric::rules::Classifier;
use ghostclock_link::{client_config, serve, server_config, spawn_sender};
use ghostclock_link::{FabricEvent, Message, TlsPaths};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

struct Pki {
    dir: PathBuf,
    ca: rcgen::Certificate,
    ca_key: KeyPair,
}

impl Pki {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("gc-fabric-{}-{tag}", std::process::id()));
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

const CONFIG: &str = r#"
source = "fabric-collector"
[l2]
endpoint = "unused:0"
server_name = "correlator"
ca = "unused"
cert = "unused"
key = "unused"
[[switches]]
id = "leaf-a1"
addrs = ["127.0.0.1"]
[[rules]]
contains = "changed state to down"
kind = "link-down"
"#;

async fn start_l2(pki: &Pki) -> (String, mpsc::Receiver<Message>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, rx) = mpsc::channel(8);
    let config = server_config(&pki.issue("correlator")).unwrap();
    tokio::spawn(serve(listener, config, tx));
    (addr, rx)
}

async fn start_collector(pki: &Pki, l2: String) -> SocketAddr {
    let config = client_config(&pki.issue("fabric-collector")).unwrap();
    let tx = spawn_sender(l2, "correlator".into(), config).unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let cfg = Config::parse(CONFIG).unwrap();
    let classifier = Classifier::new(&cfg);
    tokio::spawn(collector::run(sock, classifier, cfg.source, tx));
    addr
}

#[tokio::test]
async fn matching_syslog_line_reaches_the_correlator() {
    let pki = Pki::new("e2e");
    let (l2, mut rx) = start_l2(&pki).await;
    let collector = start_collector(&pki, l2).await;
    let switch = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    switch
        .send_to(b"<189>%SYS-5-CONFIG_I: Configured from console", collector)
        .await
        .unwrap();
    switch
        .send_to(b"<187>... Ethernet1, changed state to down", collector)
        .await
        .unwrap();

    let first = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
    assert_eq!(
        first.ok().flatten(),
        Some(Message::Fabric(FabricEvent {
            source: "fabric-collector".into(),
            switch: "leaf-a1".into(),
            kind: "link-down".into(),
        }))
    );
    // Kurala uymayan satır hiçbir ileti üretmez.
    let extra = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
    assert!(extra.is_err(), "beklenmeyen ileti: {extra:?}");
}
