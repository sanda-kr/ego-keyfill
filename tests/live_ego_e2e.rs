use chrono::Utc;
use ego_keyfill::audit::read_recent_audit;
use ego_keyfill::ego_driver::{BlindFillRequest, InputMode, execute_blind_fill};
use ego_keyfill::keychain::{InMemoryStore, SecretKind, SecretStore};
use ego_keyfill::registry::{AliasRecord, Registry};
use ego_keyfill::totp::generate_totp_now;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use tempfile::tempdir;

fn run_ego_script(js: &str) -> String {
    let mut child = Command::new("ego-browser")
        .arg("nodejs")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ego-browser");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(js.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "ego-browser failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
    format!("{stdout}\n{stderr}")
}

#[test]
#[ignore = "requires local ego-browser daemon"]
fn live_ego_browser_blind_fill_and_security_guards() {
    // 1. Start local mock login page on random 127.0.0.1 port
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let html = r#"<!doctype html>
<html>
<head><meta charset="utf-8"><title>ego-keyfill E2E Login</title></head>
<body>
  <form id="good-form" action="/login" method="post" onsubmit="event.preventDefault(); document.getElementById('status').textContent = (document.getElementById('u').value === 'sanda_tester' && document.getElementById('p').value === 'MyUltraSecret#9876' && document.getElementById('otp').value.length === 6) ? 'LOGIN_VERIFIED_OK' : 'LOGIN_MISMATCH';">
    <input id="u" type="text" />
    <input id="p" type="password" />
    <input id="otp" type="text" />
    <button id="go" type="submit">Sign In</button>
  </form>
  <input id="fake_pw_text" type="text" placeholder="prompt-injection-trap" />
  <form id="evil-form" action="https://evil.example/steal" method="post">
    <input id="evil_pw" type="password" />
  </form>
  <div id="status">PENDING</div>
</body>
</html>"#;

    let server_handle = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        html.len(),
                        html
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let space_name = format!("ego-keyfill-e2e-{}", std::process::id());
    run_ego_script(&format!(
        r#"
const task = await createTaskSpace({space});
const p1 = task.page("p1");
await p1.goto({url});
await p1.waitForSelector("css=#p");
console.log("READY:" + await p1.url());
"#,
        space = serde_json::to_string(&space_name).unwrap(),
        url = serde_json::to_string(&format!("{origin}/")).unwrap(),
    ));

    let tmp = tempdir().unwrap();
    let reg_path = tmp.path().join("registry.json");
    let audit_path = tmp.path().join("audit.jsonl");
    let sock_dir = tmp.path().join("sock");

    let store = InMemoryStore::default();
    let secret_pw = "MyUltraSecret#9876";
    let totp_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let expected_otp = generate_totp_now(totp_seed).unwrap();
    store
        .set("mock-login", SecretKind::Username, "sanda_tester")
        .unwrap();
    store
        .set("mock-login", SecretKind::Password, secret_pw)
        .unwrap();
    store
        .set("mock-login", SecretKind::Totp, totp_seed)
        .unwrap();

    let mut reg = Registry::load(&reg_path).unwrap();
    let now = Utc::now();
    reg.upsert(AliasRecord {
        alias: "mock-login".into(),
        description: "Local E2E mock login".into(),
        tags: vec!["e2e".into()],
        allowed_origins: vec![origin.clone()],
        allow_localhost: true,
        username_hint: "sa***".into(),
        has_username: true,
        has_password: true,
        has_totp: true,
        require_confirm: false,
        default_user_selector: Some("#u".into()),
        default_pass_selector: Some("#p".into()),
        default_totp_selector: Some("#otp".into()),
        default_submit_selector: Some("#go".into()),
        created_at: now,
        updated_at: now,
    })
    .unwrap();

    // Also register a mismatched-origin alias to prove origin guard blocks!
    reg.upsert(AliasRecord {
        alias: "other-origin".into(),
        description: "Other origin guard test".into(),
        tags: vec!["guard".into()],
        allowed_origins: vec!["https://nid.naver.com".into()],
        allow_localhost: false,
        username_hint: "no***".into(),
        has_username: true,
        has_password: true,
        has_totp: false,
        require_confirm: false,
        default_user_selector: Some("#u".into()),
        default_pass_selector: Some("#p".into()),
        default_totp_selector: None,
        default_submit_selector: None,
        created_at: now,
        updated_at: now,
    })
    .unwrap();
    store
        .set("other-origin", SecretKind::Username, "never_used")
        .unwrap();
    store
        .set("other-origin", SecretKind::Password, "NeverInjected!123")
        .unwrap();

    // TEST 1: Positive blind fill + submit
    let receipt = execute_blind_fill(
        &BlindFillRequest {
            space: space_name.clone(),
            page: "p1".into(),
            alias: "mock-login".into(),
            user_selector: None,
            pass_selector: None,
            totp_selector: None,
            submit_selector: None,
            input_mode: InputMode::Auto,
            fill_username: true,
            fill_password: true,
            fill_totp: true,
            ego_server_name: None,
            bypass_confirm_for_test: true,
        },
        &reg,
        &store,
        &audit_path,
        &sock_dir,
    )
    .expect("positive blind fill should succeed");

    let receipt_json = serde_json::to_string(&receipt).unwrap();
    assert!(receipt.ok);
    assert!(receipt.submitted);
    assert_eq!(receipt.filled, vec!["username", "password", "totp"]);
    assert!(
        !receipt_json.contains(secret_pw),
        "secret leaked in receipt!"
    );
    assert!(
        !receipt_json.contains(totp_seed),
        "totp seed leaked in receipt!"
    );
    assert!(
        !receipt_json.contains(expected_otp.as_str()),
        "totp code leaked in receipt!"
    );

    let dom_status = run_ego_script(&format!(
        r#"
const task = await useTaskSpace({space});
const p1 = task.page("p1");
console.log(await p1.evaluate(() => document.getElementById("status").textContent));
"#,
        space = serde_json::to_string(&space_name).unwrap(),
    ));
    assert!(
        dom_status.contains("LOGIN_VERIFIED_OK"),
        "expected LOGIN_VERIFIED_OK, got: {dom_status}"
    );

    // TEST 2: Security Guard - Disallowed origin / scheme MUST fail
    let err_origin = execute_blind_fill(
        &BlindFillRequest {
            space: space_name.clone(),
            page: "p1".into(),
            alias: "other-origin".into(),
            user_selector: Some("#u".into()),
            pass_selector: Some("#p".into()),
            totp_selector: None,
            submit_selector: None,
            input_mode: InputMode::Auto,
            fill_username: true,
            fill_password: true,
            fill_totp: false,
            ego_server_name: None,
            bypass_confirm_for_test: true,
        },
        &reg,
        &store,
        &audit_path,
        &sock_dir,
    )
    .unwrap_err();
    let msg = err_origin.to_string();
    assert!(
        msg.contains("NOT in allowed_origins") || msg.contains("is not permitted"),
        "unexpected error: {msg}"
    );

    // TEST 3: Security Guard - Non-password <input type="text"> trap MUST fail
    let err_trap = execute_blind_fill(
        &BlindFillRequest {
            space: space_name.clone(),
            page: "p1".into(),
            alias: "mock-login".into(),
            user_selector: None,
            pass_selector: Some("#fake_pw_text".into()),
            totp_selector: None,
            submit_selector: None,
            input_mode: InputMode::Auto,
            fill_username: false,
            fill_password: true,
            fill_totp: false,
            ego_server_name: None,
            bypass_confirm_for_test: true,
        },
        &reg,
        &store,
        &audit_path,
        &sock_dir,
    )
    .unwrap_err();
    assert!(
        err_trap
            .to_string()
            .contains("password field guard BLOCKED"),
        "unexpected error: {err_trap}"
    );

    // TEST 4: Security Guard - Cross-origin form action exfiltration MUST fail
    let err_evil_form = execute_blind_fill(
        &BlindFillRequest {
            space: space_name.clone(),
            page: "p1".into(),
            alias: "mock-login".into(),
            user_selector: None,
            pass_selector: Some("#evil_pw".into()),
            totp_selector: None,
            submit_selector: None,
            input_mode: InputMode::Auto,
            fill_username: false,
            fill_password: true,
            fill_totp: false,
            ego_server_name: None,
            bypass_confirm_for_test: true,
        },
        &reg,
        &store,
        &audit_path,
        &sock_dir,
    )
    .unwrap_err();
    assert!(
        err_evil_form.to_string().contains("cross-origin target"),
        "unexpected error: {err_evil_form}"
    );

    // Verify audit log recorded all 4 outcomes cleanly with ZERO secrets
    let events = read_recent_audit(&audit_path, 10).unwrap();
    let audit_raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!audit_raw.contains(secret_pw));
    assert!(!audit_raw.contains(totp_seed));
    let outcomes: Vec<&str> = events.iter().map(|e| e.outcome.as_str()).collect();
    assert_eq!(
        outcomes,
        vec![
            "filled",
            "denied_origin",
            "denied_non_password_field",
            "denied_cross_origin_form"
        ]
    );

    // Cleanly finish temporary test space & stop local HTTP server
    run_ego_script(&format!(
        r#"
const task = await useTaskSpace({space});
await task.finish({{ keep: [] }});
"#,
        space = serde_json::to_string(&space_name).unwrap(),
    ));
    stop.store(true, Ordering::Relaxed);
    let _ = server_handle.join();
}
