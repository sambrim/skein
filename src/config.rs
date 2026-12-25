//! Runtime configuration for optional, key-based data sources.
//!
//! API keys can be set three ways, in order of precedence: the in-app settings
//! panel (persisted to a local JSON file), then environment variables (used to
//! fill any slot the file doesn't set at startup). Keys are mutable at runtime
//! via [`Config::set`], so the UI can enable sources without a restart.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::RwLock;

use serde::Serialize;

/// A key-based source Skein knows about. Add new sources here.
pub struct KeySlot {
    pub env: &'static str,
    pub label: &'static str,
}

pub const KEY_SLOTS: &[KeySlot] = &[
    KeySlot { env: "SHODAN_API_KEY", label: "Shodan" },
    KeySlot { env: "VIRUSTOTAL_API_KEY", label: "VirusTotal" },
];

/// Non-secret status of one key slot, for the settings UI.
#[derive(Serialize)]
pub struct KeyStatus {
    pub env: &'static str,
    pub label: &'static str,
    pub set: bool,
    /// A masked hint (last 4 chars) so the user can tell which key is stored.
    pub preview: Option<String>,
}

pub struct Config {
    path: PathBuf,
    keys: RwLock<HashMap<String, String>>,
}

impl Config {
    /// Load keys from the settings file, then fill any unset slot from the
    /// environment. The file (set via the UI) therefore wins over env vars.
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut keys: HashMap<String, String> = if path.exists() {
            std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        } else {
            HashMap::new()
        };
        for slot in KEY_SLOTS {
            if !keys.contains_key(slot.env) {
                if let Ok(v) = std::env::var(slot.env) {
                    let v = v.trim().to_string();
                    if !v.is_empty() {
                        keys.insert(slot.env.to_string(), v);
                    }
                }
            }
        }
        Config { path, keys: RwLock::new(keys) }
    }

    pub fn get(&self, name: &str) -> Option<String> {
        self.keys.read().unwrap().get(name).filter(|v| !v.is_empty()).cloned()
    }

    pub fn has(&self, name: &str) -> bool {
        self.keys.read().unwrap().get(name).is_some_and(|v| !v.is_empty())
    }

    /// Set a key (non-empty value) or clear it (empty value), then persist.
    pub fn set(&self, name: &str, value: &str) -> std::io::Result<()> {
        if !KEY_SLOTS.iter().any(|s| s.env == name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unknown API key: {name}"),
            ));
        }
        {
            let mut k = self.keys.write().unwrap();
            let v = value.trim();
            if v.is_empty() {
                k.remove(name);
            } else {
                k.insert(name.to_string(), v.to_string());
            }
        }
        self.persist()
    }

    fn persist(&self) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        let json = {
            let k = self.keys.read().unwrap();
            serde_json::to_vec_pretty(&*k).unwrap_or_else(|_| b"{}".to_vec())
        };
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &json)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Non-secret status of every known key slot.
    pub fn status(&self) -> Vec<KeyStatus> {
        let k = self.keys.read().unwrap();
        KEY_SLOTS
            .iter()
            .map(|slot| {
                let val = k.get(slot.env).filter(|v| !v.is_empty());
                KeyStatus {
                    env: slot.env,
                    label: slot.label,
                    set: val.is_some(),
                    preview: val.map(|v| mask(v)),
                }
            })
            .collect()
    }

    /// Names of configured keys (for the startup banner).
    pub fn configured(&self) -> Vec<String> {
        let k = self.keys.read().unwrap();
        let mut v: Vec<String> = k
            .iter()
            .filter(|(_, val)| !val.is_empty())
            .map(|(name, _)| name.clone())
            .collect();
        v.sort();
        v
    }
}

fn mask(v: &str) -> String {
    let n = v.chars().count();
    if n <= 4 {
        "••••".to_string()
    } else {
        let last: String = v.chars().skip(n - 4).collect();
        format!("••••{last}")
    }
}
