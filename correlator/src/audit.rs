//! Append-only denetim kaydı: her satır bir öncekinin SHA-256 özetini taşır,
//! böylece geriye dönük değişiklik/silme `verify` ile görülür (mimari §11.2).

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const GENESIS: &str = "genesis";

#[derive(Serialize, Deserialize)]
struct Line {
    ts_unix_ms: u64,
    prev: String,
    record: serde_json::Value,
    hash: String,
}

fn digest(ts: u64, prev: &str, record: &serde_json::Value) -> String {
    let mut h = Sha256::new();
    h.update(ts.to_be_bytes());
    h.update(prev.as_bytes());
    h.update(record.to_string().as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Zinciri doğrular; son satırın özetini döndürür.
pub fn verify(path: &Path) -> Result<String> {
    let mut prev = GENESIS.to_owned();
    if !path.exists() {
        return Ok(prev);
    }
    for (n, text) in BufReader::new(File::open(path)?).lines().enumerate() {
        let line: Line = serde_json::from_str(&text?)
            .with_context(|| format!("denetim kaydı satır {} bozuk", n + 1))?;
        ensure!(
            line.prev == prev && line.hash == digest(line.ts_unix_ms, &line.prev, &line.record),
            "denetim kaydı zinciri satır {}'de kırık",
            n + 1
        );
        prev = line.hash;
    }
    Ok(prev)
}

pub struct AuditLog {
    file: File,
    prev: String,
}

impl AuditLog {
    /// Var olan kayıt doğrulanamazsa AÇILMAZ.
    pub fn open(path: &Path) -> Result<Self> {
        let prev = verify(path)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("denetim kaydı açılamadı: {}", path.display()))?;
        Ok(Self { file, prev })
    }

    pub fn append(&mut self, ts_unix_ms: u64, record: &impl Serialize) -> Result<()> {
        let record = serde_json::to_value(record)?;
        let hash = digest(ts_unix_ms, &self.prev, &record);
        let line = Line {
            ts_unix_ms,
            prev: self.prev.clone(),
            record,
            hash: hash.clone(),
        };
        let mut text = serde_json::to_string(&line)?;
        text.push('\n');
        self.file.write_all(text.as_bytes())?;
        self.file.sync_data()?;
        self.prev = hash;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_tampering_and_continues_the_chain_after_reopen() {
        let path = std::env::temp_dir().join(format!("gc-audit-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        AuditLog::open(&path).unwrap().append(1, &"ilk").unwrap();
        AuditLog::open(&path).unwrap().append(2, &"ikinci").unwrap();
        verify(&path).unwrap();

        let tampered = std::fs::read_to_string(&path)
            .unwrap()
            .replace("ilk", "sahte");
        std::fs::write(&path, tampered).unwrap();
        assert!(verify(&path).is_err());
        assert!(AuditLog::open(&path).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
