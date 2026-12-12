//! Dışa giden yollar (HTTP, webhook, OTLP). Alıcılar yalnız yereldir.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ghostclock_core::state::HealthState;
use ghostclock_correlator::advisor::Recommendation;
use ghostclock_correlator::engine::{Incident, Suspect, SuspectKind};
use ghostclock_correlator::hmac::{hex, hmac_sha256};
use ghostclock_correlator::http::{post_with_retry, retryable, Endpoint, HttpClient};
use ghostclock_correlator::notify::{
    payload, signature, wants, ChangeKind, Notification, Notifier, WebhookCfg,
};
use ghostclock_correlator::otlp::{export_request, log_record, OtlpCfg, OtlpExporter};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

const WAIT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------- yardımcılar

struct Request {
    head: String,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.split("\r\n").skip(1).find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    fn line(&self) -> &str {
        self.head.split("\r\n").next().unwrap_or_default()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

async fn exchange(mut s: impl AsyncRead + AsyncWrite + Unpin, status: u16) -> Option<Request> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&chunk[..n]);
        let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&data[..end]).into_owned();
        let mut req = Request {
            head,
            body: data[end + 4..].to_vec(),
        };
        let len: usize = req.header("content-length")?.parse().ok()?;
        if req.body.len() < len {
            continue;
        }
        req.body.truncate(len);
        let reply =
            format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        s.write_all(reply.as_bytes()).await.ok()?;
        s.shutdown().await.ok();
        return Some(req);
    }
}

/// Her isteğe sıradaki durum kodunu döner (liste biterse 204).
async fn server(
    statuses: Vec<u16>,
    tls: Option<TlsAcceptor>,
) -> (u16, mpsc::UnboundedReceiver<Request>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut statuses = statuses.into_iter();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let status = statuses.next().unwrap_or(204);
            let req = match &tls {
                Some(a) => match a.accept(stream).await {
                    Ok(s) => exchange(s, status).await,
                    Err(_) => None,
                },
                None => exchange(stream, status).await,
            };
            if let Some(r) = req {
                let _ = tx.send(r);
            }
        }
    });
    (port, rx)
}

async fn next(rx: &mut mpsc::UnboundedReceiver<Request>) -> Request {
    tokio::time::timeout(WAIT, rx.recv())
        .await
        .unwrap()
        .unwrap()
}

fn temp(name: &str, content: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("gc-nb-{}-{name}", std::process::id()));
    std::fs::write(&path, content).unwrap();
    path
}

fn client(ep: &Endpoint, ca: Option<&std::path::Path>) -> HttpClient {
    HttpClient::new(ep, ca, Duration::from_secs(5)).unwrap()
}

fn incident(state: HealthState, maintenance: Option<&str>) -> Incident {
    Incident {
        id: 7,
        suspect: Suspect {
            kind: SuspectKind::Switch,
            location: "leaf-a1".into(),
            probability: 0.8,
        },
        affected: vec!["n1/A".into(), "n2/A".into()],
        evidence: vec!["kanıt".into()],
        worst_state: state,
        min_confidence: 0.9,
        suppressed: maintenance.is_some(),
        fabric_explained: false,
        maintenance: maintenance.map(Into::into),
    }
}

fn note(change: ChangeKind, state: HealthState, maintenance: Option<&str>) -> Notification {
    Notification {
        change,
        ts_unix_ms: 1_700_000_000_123,
        incident: incident(state, maintenance),
        recommendation: Some(Recommendation {
            incident_id: 7,
            action: "incele".into(),
            target: "leaf-a1".into(),
            automation_eligible: false,
            blocked_by: vec!["otomasyon kapalı"],
        }),
    }
}

fn webhook(url: String) -> WebhookCfg {
    WebhookCfg {
        name: "noc".into(),
        url,
        ca: None,
        hmac_secret_file: None,
        authorization_file: None,
        events: vec![
            ChangeKind::Opened,
            ChangeKind::Updated,
            ChangeKind::Resolved,
        ],
        include_suppressed: false,
        timeout_ms: 5000,
    }
}

// ---------------------------------------------------------------- uç nokta

#[test]
fn endpoint_parsing_accepts_valid_urls() {
    let cases = [
        ("http://noc.local", false, "noc.local", 80, "/", "noc.local"),
        (
            "https://noc.local/hook",
            true,
            "noc.local",
            443,
            "/hook",
            "noc.local",
        ),
        (
            "http://10.0.0.1:8080/a/b?x=1",
            false,
            "10.0.0.1",
            8080,
            "/a/b?x=1",
            "10.0.0.1:8080",
        ),
        ("https://[::1]:4318", true, "::1", 4318, "/", "[::1]:4318"),
        (
            "http://[fe80::2]/x",
            false,
            "fe80::2",
            80,
            "/x",
            "[fe80::2]",
        ),
        ("https://h:443?q=1", true, "h", 443, "/?q=1", "h"),
    ];
    for (url, https, host, port, path, header) in cases {
        let e = Endpoint::parse(url).unwrap();
        assert_eq!(
            (e.https, e.host.as_str(), e.port, e.path.as_str()),
            (https, host, port, path),
            "{url}"
        );
        assert_eq!(e.host_header(), header, "{url}");
    }
}

#[test]
fn endpoint_parsing_rejects_bad_urls() {
    for url in [
        "",
        "noc.local",
        "ftp://noc.local",
        "http://",
        "http:///path",
        "http://:80",
        "http://user:pw@noc.local",
        "http://noc.local:0",
        "http://noc.local:70000",
        "http://noc.local:+80",
        "http://noc.local:",
        "http://noc local",
        "http://noc.local/a b",
        "http://noc.local/\r\nX: 1",
        "http://noc.local/\u{7f}",
        "http://::1/",
        "http://[::1/",
        "http://[::1]x/",
        "http://noc.local/#frag",
    ] {
        assert!(Endpoint::parse(url).is_err(), "kabul edildi: {url:?}");
    }
}

#[test]
fn otlp_path_suffix_is_appended_once() {
    let path = |u: &str| {
        Endpoint::parse(u)
            .unwrap()
            .with_path_suffix("/v1/logs")
            .path
    };
    assert_eq!(path("http://c:4318"), "/v1/logs");
    assert_eq!(path("http://c:4318/otlp/"), "/otlp/v1/logs");
    assert_eq!(path("http://c:4318/v1/logs"), "/v1/logs");
}

#[test]
fn retryable_statuses() {
    assert!([408, 429, 500, 503, 599].into_iter().all(retryable));
    assert!(![200, 204, 301, 400, 401, 404, 600]
        .into_iter()
        .any(retryable));
}

// ---------------------------------------------------------------- HTTP

#[tokio::test]
async fn post_sends_a_well_formed_request() {
    let (port, mut rx) = server(vec![204], None).await;
    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}/hook")).unwrap();
    let headers = vec![("X-Test".to_string(), "değil-ascii-ok".to_string())];
    let status = client(&ep, None)
        .post(&ep, &headers, b"{\"a\":1}")
        .await
        .unwrap();
    assert_eq!(status, 204);
    let r = next(&mut rx).await;
    assert_eq!(r.line(), "POST /hook HTTP/1.1");
    assert_eq!(r.header("host"), Some(format!("127.0.0.1:{port}").as_str()));
    assert_eq!(r.header("content-length"), Some("7"));
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(r.header("connection"), Some("close"));
    assert!(r.header("user-agent").unwrap().starts_with("ghostclock/"));
    assert_eq!(r.header("x-test"), Some("değil-ascii-ok"));
    assert_eq!(r.body, b"{\"a\":1}");
}

#[tokio::test]
async fn post_rejects_header_injection() {
    let ep = Endpoint::parse("http://127.0.0.1:9/").unwrap();
    for (k, v) in [
        ("X-A", "1\r\nX-B: 2"),
        ("X-A\n", "1"),
        ("", "1"),
        ("X A", "1"),
    ] {
        let headers = vec![(k.to_string(), v.to_string())];
        let e = client(&ep, None)
            .post(&ep, &headers, b"")
            .await
            .unwrap_err();
        assert!(e.to_string().contains("başlık"), "{e:#}");
    }
}

#[tokio::test]
async fn https_post_verifies_against_the_configured_ca() {
    let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = params.self_signed(&ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let (port, mut rx) = server(vec![200], Some(TlsAcceptor::from(Arc::new(config)))).await;
    let ep = Endpoint::parse(&format!("https://localhost:{port}/s")).unwrap();
    let ca_file = temp("ca.pem", &ca.pem());
    let status = client(&ep, Some(&ca_file))
        .post(&ep, &[], b"{}")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(next(&mut rx).await.body, b"{}");
    assert!(HttpClient::new(&ep, None, WAIT).is_err(), "https CA ister");
}

#[tokio::test]
async fn retry_on_503_but_not_on_400() {
    let (port, mut rx) = server(vec![503, 204], None).await;
    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
    let c = client(&ep, None);
    assert_eq!(post_with_retry(&c, &ep, &[], b"{}", 4).await.unwrap(), 204);
    next(&mut rx).await;
    next(&mut rx).await;
    assert!(rx.try_recv().is_err());

    let (port, mut rx) = server(vec![400], None).await;
    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
    assert_eq!(post_with_retry(&c, &ep, &[], b"{}", 4).await.unwrap(), 400);
    next(&mut rx).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn connection_errors_are_reported() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
    assert!(post_with_retry(&client(&ep, None), &ep, &[], b"", 1)
        .await
        .is_err());
}

// ---------------------------------------------------------------- HMAC

#[test]
fn hmac_matches_rfc_4231() {
    let cases: [(Vec<u8>, &[u8], &str); 3] = [
        (
            vec![0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            vec![0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
    ];
    for (key, msg, want) in cases {
        assert_eq!(hex(&hmac_sha256(&key, msg)), want);
    }
}

// ---------------------------------------------------------------- webhook

#[test]
fn payload_has_the_documented_schema() {
    let p = payload(&note(ChangeKind::Opened, HealthState::Degraded, None));
    assert_eq!(p["schema"], "ghostclock.incident.v1");
    assert_eq!(p["sent_unix_ms"], 1_700_000_000_123u64);
    assert_eq!(p["change"], "opened");
    assert_eq!(p["incident"]["id"], 7);
    assert_eq!(p["incident"]["suppressed"], false);
    assert!(p["incident"].get("maintenance").is_none());
    assert_eq!(p["recommendation"]["automation_eligible"], false);
    let mut n = note(ChangeKind::Resolved, HealthState::Degraded, Some("bakım"));
    n.recommendation = None;
    let p = payload(&n);
    assert_eq!(p["incident"]["maintenance"], "bakım");
    assert!(p["recommendation"].is_null());
}

#[test]
fn signature_covers_timestamp_and_body() {
    let sig = signature(b"sir", 42, b"{}");
    assert_eq!(
        sig,
        format!("sha256={}", hex(&hmac_sha256(b"sir", b"42.{}")))
    );
    assert_ne!(sig, signature(b"sir", 43, b"{}"));
}

#[test]
fn wants_filters_by_event_and_suppression() {
    let mut cfg = webhook("http://x/".into());
    cfg.events = vec![ChangeKind::Opened];
    let open = note(ChangeKind::Opened, HealthState::Degraded, None);
    let resolved = note(ChangeKind::Resolved, HealthState::Degraded, None);
    let quiet = note(ChangeKind::Opened, HealthState::Degraded, Some("b"));
    assert!(wants(&cfg, &open));
    assert!(!wants(&cfg, &resolved));
    assert!(!wants(&cfg, &quiet));
    cfg.include_suppressed = true;
    assert!(wants(&cfg, &quiet));
}

#[test]
fn notifier_validation_rejects_bad_configs() {
    let ok = webhook("http://127.0.0.1:1/".into());
    assert!(Notifier::validate(std::slice::from_ref(&ok)).is_ok());
    assert!(Notifier::validate(&[ok.clone(), ok.clone()]).is_err(), "ad");
    let bad = |f: &dyn Fn(&mut WebhookCfg)| {
        let mut c = ok.clone();
        f(&mut c);
        assert!(Notifier::validate(&[c.clone()]).is_err(), "{c:?}");
    };
    bad(&|c| c.name = String::new());
    bad(&|c| c.url = "ftp://x".into());
    bad(&|c| c.url = "https://x/".into());
    bad(&|c| c.events.clear());
    bad(&|c| c.timeout_ms = 0);
    bad(&|c| c.hmac_secret_file = Some("yok-boyle-dosya".into()));
    bad(&|c| c.hmac_secret_file = Some(temp("empty", "\n")));
    bad(&|c| c.authorization_file = Some(temp("multi", "Bearer a\r\nX: 1\n")));
}

#[tokio::test]
async fn notifier_delivers_signed_requests_and_resolves_what_it_opened() {
    let (port, mut rx) = server(vec![204, 204], None).await;
    let mut cfg = webhook(format!("http://127.0.0.1:{port}/hook"));
    cfg.hmac_secret_file = Some(temp("secret", "gizli-anahtar\n"));
    cfg.authorization_file = Some(temp("auth", "Bearer deneme\n"));
    let notifier = Notifier::start(&[cfg]).unwrap();
    notifier.publish(&note(ChangeKind::Opened, HealthState::Degraded, None));
    let r = next(&mut rx).await;
    let ts: u64 = r.header("x-ghostclock-timestamp").unwrap().parse().unwrap();
    assert_eq!(r.header("x-ghostclock-event"), Some("incident.opened"));
    assert_eq!(r.header("authorization"), Some("Bearer deneme"));
    assert_eq!(
        r.header("x-ghostclock-signature"),
        Some(signature(b"gizli-anahtar", ts, &r.body).as_str())
    );
    // Açık olay bakım sırasında kapanır: alıcı "resolved" almalı, yoksa asılı kalır.
    notifier.publish(&note(
        ChangeKind::Resolved,
        HealthState::Degraded,
        Some("b"),
    ));
    assert_eq!(next(&mut rx).await.json()["change"], "resolved");
    notifier.shutdown(WAIT).await;
}

#[tokio::test]
async fn shutdown_flushes_queued_notifications() {
    let (port, mut rx) = server(vec![], None).await;
    let notifier = Notifier::start(&[webhook(format!("http://127.0.0.1:{port}/"))]).unwrap();
    for _ in 0..3 {
        notifier.publish(&note(ChangeKind::Updated, HealthState::Degraded, None));
    }
    notifier.shutdown(WAIT).await;
    for _ in 0..3 {
        next(&mut rx).await;
    }
}

// ---------------------------------------------------------------- OTLP

fn attribute<'a>(record: &'a Value, key: &str) -> Option<&'a Value> {
    record["attributes"]
        .as_array()?
        .iter()
        .find(|a| a["key"] == key)
        .map(|a| &a["value"])
}

#[test]
fn otlp_record_uses_typed_attributes() {
    let r = log_record(&note(ChangeKind::Opened, HealthState::Critical, None));
    assert_eq!(r["timeUnixNano"], "1700000000123000000");
    assert_eq!(r["observedTimeUnixNano"], "1700000000123000000");
    assert_eq!(
        (&r["severityNumber"], &r["severityText"]),
        (&17.into(), &"ERROR".into())
    );
    assert!(r["body"]["stringValue"]
        .as_str()
        .unwrap()
        .contains("leaf-a1"));
    let a = |k| attribute(&r, k).unwrap().clone();
    assert_eq!(a("ghostclock.change")["stringValue"], "opened");
    assert_eq!(a("ghostclock.incident.id")["intValue"], "7");
    assert_eq!(a("ghostclock.suspect.kind")["stringValue"], "switch");
    assert_eq!(a("ghostclock.suspect.location")["stringValue"], "leaf-a1");
    assert_eq!(a("ghostclock.suspect.probability")["doubleValue"], 0.8);
    assert_eq!(a("ghostclock.worst_state")["stringValue"], "CRITICAL");
    assert_eq!(a("ghostclock.suppressed")["boolValue"], false);
    assert_eq!(
        a("ghostclock.affected")["arrayValue"]["values"][1]["stringValue"],
        "n2/A"
    );
    assert_eq!(
        a("ghostclock.recommendation.action")["stringValue"],
        "incele"
    );
    assert_eq!(a("ghostclock.automation_eligible")["boolValue"], false);
    assert!(attribute(&r, "ghostclock.maintenance").is_none());
}

#[test]
fn otlp_severity_mapping() {
    let severity = |c, s, m| {
        let r = log_record(&note(c, s, m));
        (
            r["severityNumber"].as_u64().unwrap(),
            r["severityText"].as_str().unwrap().to_owned(),
        )
    };
    use ChangeKind::{Opened, Resolved, Updated};
    use HealthState::{Critical, Degraded};
    assert_eq!(severity(Opened, Degraded, None), (13, "WARN".into()));
    assert_eq!(severity(Updated, Critical, None), (17, "ERROR".into()));
    assert_eq!(severity(Resolved, Critical, None), (9, "INFO".into()));
    assert_eq!(severity(Opened, Critical, Some("b")), (9, "INFO".into()));
    let r = log_record(&note(Opened, Degraded, Some("gece")));
    assert_eq!(
        attribute(&r, "ghostclock.maintenance").unwrap()["stringValue"],
        "gece"
    );
}

#[test]
fn otlp_export_request_shape() {
    let v = export_request(vec![Value::Null, Value::Null]);
    let res = &v["resourceLogs"][0];
    let attrs = &res["resource"]["attributes"];
    assert_eq!(attrs[0]["key"], "service.name");
    assert_eq!(attrs[0]["value"]["stringValue"], "ghostclock-correlator");
    assert_eq!(attrs[1]["key"], "service.version");
    let scope = &res["scopeLogs"][0];
    assert_eq!(scope["scope"]["name"], "ghostclock.correlator");
    assert_eq!(scope["logRecords"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn otlp_exporter_batches_and_flushes_on_shutdown() {
    let (port, mut rx) = server(vec![200], None).await;
    let exporter = OtlpExporter::start(&OtlpCfg {
        endpoint: format!("http://127.0.0.1:{port}"),
        ca: None,
        timeout_ms: 5000,
    })
    .unwrap();
    for _ in 0..3 {
        exporter.publish(&note(ChangeKind::Opened, HealthState::Degraded, None));
    }
    exporter.shutdown(WAIT).await;
    let r = next(&mut rx).await;
    assert_eq!(r.line(), "POST /v1/logs HTTP/1.1");
    let records = &r.json()["resourceLogs"][0]["scopeLogs"][0]["logRecords"];
    assert_eq!(records.as_array().unwrap().len(), 3);
}
