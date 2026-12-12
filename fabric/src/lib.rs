//! Fabric (switch) olay toplayıcısı: syslog'u dinler, kaynak IP'yi switch
//! kimliğine eşler ve olayı mTLS ile L2 korelasyonuna iletir (mimari §10.1).
//! Switch'lere hiçbir şey yazmaz; yalnız okur.

pub mod collector;
pub mod config;
pub mod rules;
