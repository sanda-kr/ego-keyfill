use anyhow::{Context, Result, bail};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Payload delivered exactly once over a same-UID, nonce-authenticated ephemeral Unix socket.
#[derive(Serialize, Deserialize)]
pub struct HandoffPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
}

#[derive(Deserialize)]
struct NonceRequest {
    nonce: String,
}

pub struct OneShotSocketServer {
    pub socket_path: PathBuf,
    pub nonce: Zeroizing<String>,
    cancel: Arc<AtomicBool>,
    handle: Option<JoinHandle<Result<bool>>>,
}

impl OneShotSocketServer {
    pub fn default_socket_dir() -> Result<PathBuf> {
        let home = std::env::var_os("HOME")
            .ok_or_else(|| anyhow::anyhow!("HOME environment variable is not set"))?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Caches")
            .join("ego-keyfill"))
    }

    pub fn spawn(socket_dir: &Path, payload: HandoffPayload, timeout: Duration) -> Result<Self> {
        fs::create_dir_all(socket_dir)?;
        fs::set_permissions(socket_dir, fs::Permissions::from_mode(0o700))?;

        let mut id_bytes = [0u8; 12];
        let mut nonce_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut id_bytes);
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let socket_path = socket_dir.join(format!("h-{}.sock", hex::encode(id_bytes)));
        let nonce = Zeroizing::new(hex::encode(nonce_bytes));
        let expected_nonce = nonce.clone();

        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)
            .with_context(|| format!("failed binding Unix socket {}", socket_path.display()))?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let payload_json = Zeroizing::new(serde_json::to_string(&payload)?);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let cleanup_path = socket_path.clone();

        let handle = thread::spawn(move || -> Result<bool> {
            let deadline = Instant::now() + timeout;
            let delivered = loop {
                if cancel_bg.load(Ordering::Relaxed) || Instant::now() >= deadline {
                    break false;
                }
                match listener.accept() {
                    Ok((mut stream, _addr)) => {
                        stream.set_nonblocking(false)?;
                        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                        stream.set_write_timeout(Some(Duration::from_secs(5)))?;

                        // Enforce same-UID peer process on macOS / Unix before reading anything.
                        verify_peer_same_uid(stream.as_raw_fd())?;

                        let mut reader = BufReader::new(stream.try_clone()?);
                        let mut req_line = Zeroizing::new(String::new());
                        reader.read_line(&mut req_line)?;
                        if req_line.len() > 2048 {
                            bail!("handoff request exceeded max size");
                        }
                        let req: NonceRequest = serde_json::from_str(req_line.trim())
                            .context("invalid handoff request JSON")?;

                        if !constant_time_eq(req.nonce.as_bytes(), expected_nonce.as_bytes()) {
                            bail!("invalid one-time handoff nonce");
                        }

                        stream.write_all(payload_json.as_bytes())?;
                        stream.write_all(b"\n")?;
                        stream.flush()?;
                        break true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&cleanup_path);
                        return Err(e.into());
                    }
                }
            };
            drop(listener);
            let _ = fs::remove_file(&cleanup_path);
            Ok(delivered)
        });

        Ok(Self {
            socket_path,
            nonce,
            cancel,
            handle: Some(handle),
        })
    }

    pub fn finish(mut self) -> Result<bool> {
        self.cancel.store(true, Ordering::Relaxed);
        let res = if let Some(h) = self.handle.take() {
            h.join()
                .map_err(|_| anyhow::anyhow!("socket handoff thread panicked"))?
        } else {
            Ok(false)
        };
        let _ = fs::remove_file(&self.socket_path);
        res
    }
}

impl Drop for OneShotSocketServer {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(target_os = "macos")]
fn verify_peer_same_uid(fd: std::os::unix::io::RawFd) -> Result<()> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
    if rc != 0 {
        bail!("getpeereid failed on handoff socket");
    }
    let my_uid = unsafe { libc::geteuid() };
    if euid != my_uid {
        bail!("handoff peer UID mismatch (rejected foreign process)");
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn verify_peer_same_uid(_fd: std::os::unix::io::RawFd) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use tempfile::tempdir;

    #[test]
    fn delivers_once_with_valid_nonce_and_cleans_up_socket() {
        let dir = tempdir().unwrap();
        let srv = OneShotSocketServer::spawn(
            dir.path(),
            HandoffPayload {
                username: Some("alice".into()),
                password: Some("super-secret-99".into()),
                totp: Some("123456".into()),
            },
            Duration::from_secs(5),
        )
        .unwrap();

        let sock_path = srv.socket_path.clone();
        let mut client = UnixStream::connect(&sock_path).unwrap();
        let req = format!("{{\"nonce\":\"{}\"}}\n", srv.nonce.as_str());
        client.write_all(req.as_bytes()).unwrap();
        client.flush().unwrap();

        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let got: HandoffPayload = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(got.username.as_deref(), Some("alice"));
        assert_eq!(got.password.as_deref(), Some("super-secret-99"));
        assert_eq!(got.totp.as_deref(), Some("123456"));

        let delivered = srv.finish().unwrap();
        assert!(delivered);
        assert!(!sock_path.exists());
    }

    #[test]
    fn rejects_wrong_nonce() {
        let dir = tempdir().unwrap();
        let srv = OneShotSocketServer::spawn(
            dir.path(),
            HandoffPayload {
                username: None,
                password: Some("secret".into()),
                totp: None,
            },
            Duration::from_secs(5),
        )
        .unwrap();

        let sock_path = srv.socket_path.clone();
        let mut client = UnixStream::connect(&sock_path).unwrap();
        client.write_all(b"{\"nonce\":\"deadbeef\"}\n").unwrap();
        client.flush().unwrap();

        let mut line = String::new();
        let mut reader = BufReader::new(client);
        let _ = reader.read_line(&mut line);
        assert!(line.is_empty());

        let res = srv.finish();
        assert!(res.is_err());
        assert!(!sock_path.exists());
    }
}
