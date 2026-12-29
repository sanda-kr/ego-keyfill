use anyhow::{Result, bail};
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

pub const KEYCHAIN_SERVICE: &str = "kr.sanda.ego-keyfill";

#[derive(Debug, Clone, Copy)]
pub enum SecretKind {
    Username,
    Password,
    Totp,
}

impl SecretKind {
    pub fn account_key(self, alias: &str) -> String {
        match self {
            SecretKind::Username => format!("{alias}::username"),
            SecretKind::Password => format!("{alias}::password"),
            SecretKind::Totp => format!("{alias}::totp"),
        }
    }
}

pub trait SecretStore: Send + Sync {
    fn set(&self, alias: &str, kind: SecretKind, value: &str) -> Result<()>;
    fn get(&self, alias: &str, kind: SecretKind) -> Result<Option<Zeroizing<String>>>;
    fn delete(&self, alias: &str, kind: SecretKind) -> Result<()>;
}

/// Native OS Keychain backend.
///
/// - macOS: Apple `Security.framework` directly in-process (`SecItemAdd`/`SecItemCopyMatching`).
/// - Linux / Windows: OS Secret Service / Windows Credential Manager via `keyring`.
///
/// No plaintext password ever touches disk, environment variables, or subprocess argv.
pub struct OsKeychainStore {
    service: String,
}

pub type MacKeychainStore = OsKeychainStore;

impl OsKeychainStore {
    pub fn new() -> Self {
        let svc = std::env::var("EGO_KEYFILL_SERVICE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| KEYCHAIN_SERVICE.to_string());
        Self { service: svc }
    }

    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }
}

impl Default for OsKeychainStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
impl SecretStore for OsKeychainStore {
    fn set(&self, alias: &str, kind: SecretKind, value: &str) -> Result<()> {
        let account = kind.account_key(alias);
        security_framework::passwords::set_generic_password(
            &self.service,
            &account,
            value.as_bytes(),
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "macOS Keychain write failed (code {}): {}",
                e.code(),
                e.message().unwrap_or_default()
            )
        })?;
        Ok(())
    }

    fn get(&self, alias: &str, kind: SecretKind) -> Result<Option<Zeroizing<String>>> {
        let account = kind.account_key(alias);
        match security_framework::passwords::get_generic_password(&self.service, &account) {
            Ok(raw_bytes) => {
                let mut owned = Zeroizing::new(raw_bytes);
                let s = String::from_utf8(std::mem::take(&mut *owned))
                    .map_err(|_| anyhow::anyhow!("Keychain item is not valid UTF-8"))?;
                Ok(Some(Zeroizing::new(s)))
            }
            Err(e) if e.code() == -25300 => Ok(None), // errSecItemNotFound
            Err(e) => bail!(
                "macOS Keychain read failed (code {}): {}",
                e.code(),
                e.message().unwrap_or_default()
            ),
        }
    }

    fn delete(&self, alias: &str, kind: SecretKind) -> Result<()> {
        let account = kind.account_key(alias);
        match security_framework::passwords::delete_generic_password(&self.service, &account) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == -25300 => Ok(()), // already absent
            Err(e) => bail!(
                "macOS Keychain delete failed (code {}): {}",
                e.code(),
                e.message().unwrap_or_default()
            ),
        }
    }
}

#[cfg(not(target_os = "macos"))]
impl SecretStore for OsKeychainStore {
    fn set(&self, alias: &str, kind: SecretKind, value: &str) -> Result<()> {
        let entry = keyring::Entry::new(&self.service, &kind.account_key(alias))?;
        entry.set_password(value)?;
        Ok(())
    }

    fn get(&self, alias: &str, kind: SecretKind) -> Result<Option<Zeroizing<String>>> {
        let entry = keyring::Entry::new(&self.service, &kind.account_key(alias))?;
        match entry.get_password() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => bail!("OS keyring read failed: {e}"),
        }
    }

    fn delete(&self, alias: &str, kind: SecretKind) -> Result<()> {
        let entry = keyring::Entry::new(&self.service, &kind.account_key(alias))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => bail!("OS keyring delete failed: {e}"),
        }
    }
}

/// Read-only in-memory store used strictly for automated unit and integration tests.
#[derive(Default)]
pub struct InMemoryStore {
    inner: Mutex<HashMap<String, Zeroizing<String>>>,
}

impl SecretStore for InMemoryStore {
    fn set(&self, alias: &str, kind: SecretKind, value: &str) -> Result<()> {
        let mut guard = self.inner.lock().unwrap();
        guard.insert(kind.account_key(alias), Zeroizing::new(value.to_string()));
        Ok(())
    }

    fn get(&self, alias: &str, kind: SecretKind) -> Result<Option<Zeroizing<String>>> {
        let guard = self.inner.lock().unwrap();
        Ok(guard.get(&kind.account_key(alias)).cloned())
    }

    fn delete(&self, alias: &str, kind: SecretKind) -> Result<()> {
        let mut guard = self.inner.lock().unwrap();
        guard.remove(&kind.account_key(alias));
        Ok(())
    }
}
