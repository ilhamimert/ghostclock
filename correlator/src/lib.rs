//! L2 korelasyon (mimari §10) ve L3 danışman (§11.3). Mantık + denetim kaydı +
//! opt-in dışa bildirim; hiçbir switch'e/controller'a YAZMAZ.

pub mod advisor;
pub mod audit;
pub mod config;
pub mod engine;
pub mod hmac;
pub mod http;
pub mod maintenance;
pub mod notify;
pub mod otlp;
