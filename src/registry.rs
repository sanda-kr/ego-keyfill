use crate::origin::{canonicalize_allowed_origin, validate_alias};
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Non-secret metadata stored on disk (`chmod 0600`).
/// NEVER stores passwords, TOTP seeds, or plaintext secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasRecord {
    pub alias: String,
    /// Human & LLM-readable purpose description (e.g. "Work GitHub account for OSS releases")
    #[serde(default)]
    pub description: String,
    /// Optional search/routing tags (e.g. ["naver", "personal", "brandconnect"])
    #[serde(default)]
    pub tags: Vec<String>,
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub allow_localhost: bool,
    pub username_hint: String,
    pub has_username: bool,
    pub has_password: bool,
    pub has_totp: bool,
    pub require_confirm: bool,
    #[serde(default)]
    pub default_user_selector: Option<String>,
    #[serde(default)]
    pub default_pass_selector: Option<String>,
    #[serde(default)]
    pub default_totp_selector: Option<String>,
    #[serde(default)]
    pub default_submit_selector: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Registry {
    pub version: u32,
    pub entries: BTreeMap<String, AliasRecord>,
}

impl Registry {
    pub fn default_config_dir() -> Result<PathBuf> {
        let home = std::env::var_os("HOME")
            .ok_or_else(|| anyhow::anyhow!("HOME environment variable is not set"))?;
        Ok(PathBuf::from(home).join(".config").join("ego-keyfill"))
    }

    pub fn default_path() -> Result<PathBuf> {
        Ok(Self::default_config_dir()?.join("registry.json"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self {
                version: 1,
                entries: BTreeMap::new(),
            });
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed reading registry at {}", path.display()))?;
        let mut reg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed parsing registry JSON at {}", path.display()))?;
        if reg.version == 0 {
            reg.version = 1;
        }
        Ok(reg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        let serialized = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serialized)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn upsert(&mut self, mut record: AliasRecord) -> Result<()> {
        validate_alias(&record.alias)?;
        if record.allowed_origins.is_empty() {
            bail!("at least one --origin is required");
        }
        let mut normalized = Vec::with_capacity(record.allowed_origins.len());
        for raw in &record.allowed_origins {
            let canon = canonicalize_allowed_origin(raw, record.allow_localhost)?;
            if !normalized.contains(&canon) {
                normalized.push(canon);
            }
        }
        record.allowed_origins = normalized;
        self.version = 1;
        self.entries.insert(record.alias.clone(), record);
        Ok(())
    }

    pub fn get(&self, alias: &str) -> Result<&AliasRecord> {
        self.entries
            .get(alias)
            .ok_or_else(|| anyhow::anyhow!("alias '{alias}' is not registered in ego-keyfill"))
    }

    pub fn remove(&mut self, alias: &str) -> Option<AliasRecord> {
        self.entries.remove(alias)
    }

    /// Return all aliases whose allowed_origins match the given URL's exact origin,
    /// optionally filtered by a case-insensitive query matching alias, description, or tags.
    pub fn find_for_url(&self, page_url: &str, query: Option<&str>) -> Vec<&AliasRecord> {
        let q = query
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        self.entries
            .values()
            .filter(|rec| {
                let origin_ok = crate::origin::is_origin_allowed(
                    page_url,
                    &rec.allowed_origins,
                    rec.allow_localhost,
                )
                .is_ok();
                if !origin_ok {
                    return false;
                }
                match &q {
                    None => true,
                    Some(needle) => {
                        rec.alias.to_lowercase().contains(needle)
                            || rec.description.to_lowercase().contains(needle)
                            || rec.username_hint.to_lowercase().contains(needle)
                            || rec.tags.iter().any(|t| t.to_lowercase().contains(needle))
                    }
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn registry_roundtrip_and_permissions() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("registry.json");
        let mut reg = Registry::load(&path).unwrap();
        let now = Utc::now();
        reg.upsert(AliasRecord {
            alias: "github-work".into(),
            description: "Work GitHub account for OSS releases".into(),
            tags: vec!["github".into(), "work".into(), "oss".into()],
            allowed_origins: vec!["https://GITHUB.COM".into()],
            allow_localhost: false,
            username_hint: "al***@example.com".into(),
            has_username: true,
            has_password: true,
            has_totp: false,
            require_confirm: true,
            default_user_selector: Some("#login_field".into()),
            default_pass_selector: Some("#password".into()),
            default_totp_selector: None,
            default_submit_selector: Some("input[type='submit']".into()),
            created_at: now,
            updated_at: now,
        })
        .unwrap();
        reg.save(&path).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let loaded = Registry::load(&path).unwrap();
        let rec = loaded.get("github-work").unwrap();
        assert_eq!(rec.allowed_origins, vec!["https://github.com"]);
        assert_eq!(rec.username_hint, "al***@example.com");
        assert_eq!(rec.description, "Work GitHub account for OSS releases");

        assert_eq!(
            loaded.find_for_url("https://github.com/login", None).len(),
            1
        );
        assert_eq!(
            loaded
                .find_for_url("https://github.com/login", Some("oss"))
                .len(),
            1
        );
        assert_eq!(
            loaded
                .find_for_url("https://github.com/login", Some("personal"))
                .len(),
            0
        );
        assert_eq!(loaded.find_for_url("https://evil.com/login", None).len(), 0);
    }
}
