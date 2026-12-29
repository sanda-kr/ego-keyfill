use chrono::Utc;
use ego_keyfill::audit::{AuditEvent, append_audit, read_recent_audit};
use ego_keyfill::keychain::{MacKeychainStore, SecretKind, SecretStore};
use ego_keyfill::registry::{AliasRecord, Registry};
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::tempdir;

#[test]
#[cfg(target_os = "macos")]
fn macos_keychain_roundtrip_isolated_service() {
    let svc = format!("kr.sanda.ego-keyfill.selftest.{}", std::process::id());
    let store = MacKeychainStore::with_service(svc);
    let alias = "selftest-account";

    // Clean start
    store.delete(alias, SecretKind::Username).unwrap();
    store.delete(alias, SecretKind::Password).unwrap();
    store.delete(alias, SecretKind::Totp).unwrap();

    store
        .set(alias, SecretKind::Username, "tester@sanda.kr")
        .unwrap();
    store
        .set(alias, SecretKind::Password, "ZeroLeak!Pass#2026")
        .unwrap();
    store
        .set(alias, SecretKind::Totp, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        .unwrap();

    assert_eq!(
        store
            .get(alias, SecretKind::Username)
            .unwrap()
            .unwrap()
            .as_str(),
        "tester@sanda.kr"
    );
    assert_eq!(
        store
            .get(alias, SecretKind::Password)
            .unwrap()
            .unwrap()
            .as_str(),
        "ZeroLeak!Pass#2026"
    );
    assert_eq!(
        store
            .get(alias, SecretKind::Totp)
            .unwrap()
            .unwrap()
            .as_str(),
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    );

    // Cleanup and verify removal
    store.delete(alias, SecretKind::Username).unwrap();
    store.delete(alias, SecretKind::Password).unwrap();
    store.delete(alias, SecretKind::Totp).unwrap();

    assert!(store.get(alias, SecretKind::Username).unwrap().is_none());
    assert!(store.get(alias, SecretKind::Password).unwrap().is_none());
    assert!(store.get(alias, SecretKind::Totp).unwrap().is_none());
}

#[test]
fn mcp_stdio_protocol_and_zero_secret_exposure() {
    let dir = tempdir().unwrap();
    let reg_path = dir.path().join("registry.json");
    let audit_path = dir.path().join("audit.jsonl");

    let mut reg = Registry::load(&reg_path).unwrap();
    let now = Utc::now();
    reg.upsert(AliasRecord {
        alias: "naver-test".into(),
        description: "테스트용 네이버 계정".into(),
        tags: vec!["naver".into(), "test".into()],
        allowed_origins: vec!["https://nid.naver.com".into()],
        allow_localhost: false,
        username_hint: "te***@naver.com".into(),
        has_username: true,
        has_password: true,
        has_totp: true,
        require_confirm: true,
        default_user_selector: Some("#id".into()),
        default_pass_selector: Some("#pw".into()),
        default_totp_selector: None,
        default_submit_selector: Some("#log\\.login".into()),
        created_at: now,
        updated_at: now,
    })
    .unwrap();
    reg.save(&reg_path).unwrap();

    append_audit(
        &audit_path,
        &AuditEvent {
            ts: now,
            action: "add".into(),
            alias: "naver-test".into(),
            origin: Some("https://nid.naver.com".into()),
            outcome: "saved".into(),
            detail: None,
        },
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_ego-keyfill");
    let mut child = Command::new(bin)
        .arg("--config-dir")
        .arg(dir.path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"keyfill_list_aliases","arguments":{{}}}}}}"#).unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"keyfill_audit_recent","arguments":{{"limit":5}}}}}}"#).unwrap();
    }

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "mcp stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 4, "expected 4 JSON-RPC replies, got: {stdout}");

    let r1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(r1["result"]["serverInfo"]["name"], "ego-keyfill");

    let r2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    let tools = r2["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);

    let r3: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    let list_text = r3["result"]["content"][0]["text"].as_str().unwrap();
    assert!(list_text.contains("naver-test"));
    assert!(list_text.contains("https://nid.naver.com"));
    assert!(list_text.contains("te***@naver.com"));

    let r4: serde_json::Value = serde_json::from_str(lines[3]).unwrap();
    let audit_text = r4["result"]["content"][0]["text"].as_str().unwrap();
    assert!(audit_text.contains("naver-test"));

    let recent = read_recent_audit(&audit_path, 5).unwrap();
    assert_eq!(recent.len(), 1);
}
