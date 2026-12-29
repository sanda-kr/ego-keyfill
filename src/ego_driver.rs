use crate::audit::{AuditEvent, append_audit};
use crate::confirm::confirm_blind_fill;
use crate::keychain::{SecretKind, SecretStore};
use crate::origin::{is_form_action_allowed, is_origin_allowed};
use crate::redact::scrub_secrets;
use crate::registry::{AliasRecord, Registry};
use crate::socket_handoff::{HandoffPayload, OneShotSocketServer};
use crate::totp::generate_totp_now;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

const RESULT_PREFIX: &str = "EGO_KEYFILL_RESULT:";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum InputMode {
    Auto,
    Fill,
    InsertText,
}

impl InputMode {
    pub fn as_str(self) -> &'static str {
        match self {
            InputMode::Auto => "auto",
            InputMode::Fill => "fill",
            InputMode::InsertText => "insert-text",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BlindFillRequest {
    pub space: String,
    pub page: String,
    pub alias: String,
    pub user_selector: Option<String>,
    pub pass_selector: Option<String>,
    pub totp_selector: Option<String>,
    pub submit_selector: Option<String>,
    pub input_mode: InputMode,
    pub fill_username: bool,
    pub fill_password: bool,
    pub fill_totp: bool,
    pub ego_server_name: Option<String>,
    /// Allows overriding interactive confirm ONLY when an alias itself has `require_confirm == false`
    /// or inside automated local unit tests.
    pub bypass_confirm_for_test: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FillReceipt {
    pub ok: bool,
    pub alias: String,
    pub origin: String,
    pub filled: Vec<String>,
    pub submitted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FieldCheck {
    found: bool,
    visible: bool,
    tag: String,
    input_type: String,
    disabled: bool,
    readonly: bool,
    form_action: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PreflightPayload {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    url: String,
    #[serde(default)]
    user: Option<FieldCheck>,
    #[serde(default)]
    pass: Option<FieldCheck>,
    #[serde(default)]
    totp: Option<FieldCheck>,
    #[serde(default)]
    submit_found: bool,
}

#[derive(Debug, Deserialize)]
struct InjectResultPayload {
    ok: bool,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    filled: Vec<String>,
    #[serde(default)]
    submitted: bool,
}

pub fn execute_blind_fill(
    req: &BlindFillRequest,
    registry: &Registry,
    store: &dyn SecretStore,
    audit_path: &Path,
    socket_dir: &Path,
) -> Result<FillReceipt> {
    let record = registry.get(&req.alias)?;

    let user_sel = if req.fill_username && record.has_username {
        req.user_selector
            .clone()
            .or_else(|| record.default_user_selector.clone())
    } else {
        None
    };
    let pass_sel = if req.fill_password && record.has_password {
        req.pass_selector
            .clone()
            .or_else(|| record.default_pass_selector.clone())
    } else {
        None
    };
    let totp_sel = if req.fill_totp && record.has_totp {
        req.totp_selector
            .clone()
            .or_else(|| record.default_totp_selector.clone())
    } else {
        None
    };
    let submit_sel = req
        .submit_selector
        .clone()
        .or_else(|| record.default_submit_selector.clone());

    if user_sel.is_none() && pass_sel.is_none() && totp_sel.is_none() {
        bail!(
            "no target field selected: pass --user-selector / --pass-selector / --totp-selector (or configure defaults on alias '{}')",
            req.alias
        );
    }

    // === PHASE 1: Pre-flight browser DOM & origin inspection (ZERO secrets read yet!) ===
    let preflight_js = build_preflight_script(
        &req.space,
        &req.page,
        user_sel.as_deref(),
        pass_sel.as_deref(),
        totp_sel.as_deref(),
        submit_sel.as_deref(),
    )?;

    let preflight_out = run_ego_browser_nodejs(&preflight_js, req.ego_server_name.as_deref())?;
    let preflight: PreflightPayload =
        parse_result_marker(&preflight_out.stdout, &preflight_out.stderr)
            .with_context(|| format!("preflight failed: {}", preflight_out.summary()))?;

    if !preflight.ok {
        let code = preflight.error.unwrap_or_else(|| "PREFLIGHT_ERROR".into());
        log_audit(audit_path, &req.alias, None, "error", Some(&code));
        bail!("preflight rejected by browser: {code}");
    }

    // Security Gate 1: Strict exact-origin allowlist check
    let verified_origin = match is_origin_allowed(
        &preflight.url,
        &record.allowed_origins,
        record.allow_localhost,
    ) {
        Ok(o) => o,
        Err(e) => {
            log_audit(
                audit_path,
                &req.alias,
                Some(&preflight.url),
                "denied_origin",
                Some(&e.to_string()),
            );
            return Err(e);
        }
    };

    // Security Gate 2: Strict DOM field & <input type="password"> & form-action checks
    if let Some(ref u) = preflight.user {
        if !u.found || !u.visible || u.tag != "INPUT" || u.disabled || u.readonly {
            let reason = format!(
                "username field rejected (found={}, visible={}, tag={}, disabled={}, readonly={})",
                u.found, u.visible, u.tag, u.disabled, u.readonly
            );
            log_audit(
                audit_path,
                &req.alias,
                Some(&verified_origin),
                "denied_user_field",
                Some(&reason),
            );
            bail!("{reason}");
        }
        if let Err(e) = is_form_action_allowed(
            &verified_origin,
            u.form_action.as_deref(),
            &record.allowed_origins,
            record.allow_localhost,
        ) {
            log_audit(
                audit_path,
                &req.alias,
                Some(&verified_origin),
                "denied_cross_origin_form",
                Some(&e.to_string()),
            );
            return Err(e);
        }
    }

    if let Some(ref p) = preflight.pass {
        if !p.found
            || !p.visible
            || p.tag != "INPUT"
            || p.input_type != "password"
            || p.disabled
            || p.readonly
        {
            let reason = format!(
                "password field guard BLOCKED injection: target must be a visible, enabled <input type=\"password\"> (got found={}, visible={}, tag={}, type={}, disabled={}, readonly={})",
                p.found, p.visible, p.tag, p.input_type, p.disabled, p.readonly
            );
            log_audit(
                audit_path,
                &req.alias,
                Some(&verified_origin),
                "denied_non_password_field",
                Some(&reason),
            );
            bail!("{reason}");
        }
        if let Err(e) = is_form_action_allowed(
            &verified_origin,
            p.form_action.as_deref(),
            &record.allowed_origins,
            record.allow_localhost,
        ) {
            log_audit(
                audit_path,
                &req.alias,
                Some(&verified_origin),
                "denied_cross_origin_form",
                Some(&e.to_string()),
            );
            return Err(e);
        }
    }

    if let Some(ref t) = preflight.totp
        && (!t.found || !t.visible || t.tag != "INPUT" || t.disabled || t.readonly)
    {
        let reason = format!(
            "totp field rejected (found={}, visible={}, tag={}, disabled={}, readonly={})",
            t.found, t.visible, t.tag, t.disabled, t.readonly
        );
        log_audit(
            audit_path,
            &req.alias,
            Some(&verified_origin),
            "denied_totp_field",
            Some(&reason),
        );
        bail!("{reason}");
    }

    let effective_submit = if submit_sel.is_some() && preflight.submit_found {
        submit_sel.as_deref()
    } else {
        None
    };

    // Security Gate 3: Human approval prompt (when require_confirm == true)
    let mut requested_fields: Vec<&str> = Vec::new();
    if user_sel.is_some() {
        requested_fields.push("username");
    }
    if pass_sel.is_some() {
        requested_fields.push("password");
    }
    if totp_sel.is_some() {
        requested_fields.push("totp");
    }

    if record.require_confirm && !req.bypass_confirm_for_test {
        let approved = confirm_blind_fill(&record.alias, &verified_origin, &requested_fields)?;
        if !approved {
            log_audit(
                audit_path,
                &req.alias,
                Some(&verified_origin),
                "user_denied",
                None,
            );
            bail!(
                "user denied blind credential fill for alias '{}'",
                req.alias
            );
        }
    }

    // === PHASE 2: Fetch secrets from macOS Keychain & hand off once over same-UID Unix socket ===
    let mut secrets_to_scrub: Vec<Zeroizing<String>> = Vec::new();

    let username_val = if user_sel.is_some() {
        let u = store
            .get(&record.alias, SecretKind::Username)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "username not found in Keychain for alias '{}'",
                    record.alias
                )
            })?;
        secrets_to_scrub.push(u.clone());
        Some(u.to_string())
    } else {
        None
    };

    let password_val = if pass_sel.is_some() {
        let p = store
            .get(&record.alias, SecretKind::Password)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "password not found in Keychain for alias '{}'",
                    record.alias
                )
            })?;
        secrets_to_scrub.push(p.clone());
        Some(p.to_string())
    } else {
        None
    };

    let totp_val = if totp_sel.is_some() {
        let seed = store.get(&record.alias, SecretKind::Totp)?.ok_or_else(|| {
            anyhow::anyhow!(
                "TOTP secret not found in Keychain for alias '{}'",
                record.alias
            )
        })?;
        let code = generate_totp_now(&seed)?;
        secrets_to_scrub.push(seed);
        secrets_to_scrub.push(code.clone());
        Some(code.to_string())
    } else {
        None
    };

    let handoff = OneShotSocketServer::spawn(
        socket_dir,
        HandoffPayload {
            username: username_val,
            password: password_val,
            totp: totp_val,
        },
        Duration::from_secs(20),
    )?;

    let inject_js = build_inject_script(
        &req.space,
        &req.page,
        &verified_origin,
        record,
        user_sel.as_deref(),
        pass_sel.as_deref(),
        totp_sel.as_deref(),
        effective_submit,
        req.input_mode,
        &handoff.socket_path,
        handoff.nonce.as_str(),
    )?;

    let inject_out = run_ego_browser_nodejs(&inject_js, req.ego_server_name.as_deref())?;
    let delivered = handoff.finish().unwrap_or(false);

    // Defense-in-depth: scrub every secret variant from subprocess stdout & stderr before parsing/reporting!
    let safe_stdout = scrub_secrets(&inject_out.stdout, &secrets_to_scrub);
    let safe_stderr = scrub_secrets(&inject_out.stderr, &secrets_to_scrub);

    let result: InjectResultPayload = match parse_result_marker(&safe_stdout, &safe_stderr) {
        Ok(r) => r,
        Err(e) => {
            let detail =
                format!("inject parse error (delivered={delivered}): {e}; stderr={safe_stderr}");
            log_audit(
                audit_path,
                &req.alias,
                Some(&verified_origin),
                "error",
                Some(&detail),
            );
            bail!("{detail}");
        }
    };

    if !result.ok {
        let code = result.code.unwrap_or_else(|| "INJECT_FAILED".into());
        log_audit(
            audit_path,
            &req.alias,
            Some(&verified_origin),
            "error",
            Some(&code),
        );
        bail!("blind injection failed: {code}");
    }

    log_audit(
        audit_path,
        &req.alias,
        Some(&verified_origin),
        "filled",
        Some(&format!(
            "fields={} submitted={}",
            result.filled.join(","),
            result.submitted
        )),
    );

    Ok(FillReceipt {
        ok: true,
        alias: req.alias.clone(),
        origin: verified_origin,
        filled: result.filled,
        submitted: result.submitted,
        message: None,
    })
}

struct SubprocessOutput {
    status_ok: bool,
    stdout: String,
    stderr: String,
}

impl SubprocessOutput {
    fn summary(&self) -> String {
        let s = if !self.stderr.trim().is_empty() {
            self.stderr.trim()
        } else {
            self.stdout.trim()
        };
        let snippet: String = s.chars().take(400).collect();
        format!("status_ok={}, detail={snippet}", self.status_ok)
    }
}

fn run_ego_browser_nodejs(script: &str, ego_server_name: Option<&str>) -> Result<SubprocessOutput> {
    let mut cmd = Command::new("ego-browser");
    if let Some(name) = ego_server_name {
        cmd.arg(format!("--ego-server-name={name}"));
    }
    cmd.arg("nodejs")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed spawning 'ego-browser nodejs' (is ego-browser installed and on PATH?)")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }

    let out = child.wait_with_output()?;
    Ok(SubprocessOutput {
        status_ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn parse_result_marker<T: for<'de> Deserialize<'de>>(stdout: &str, stderr: &str) -> Result<T> {
    for stream in [stdout, stderr] {
        for line in stream.lines().rev() {
            if let Some(rest) = line.trim().strip_prefix(RESULT_PREFIX) {
                return serde_json::from_str(rest)
                    .context("failed decoding EGO_KEYFILL_RESULT JSON");
            }
        }
    }
    bail!("missing EGO_KEYFILL_RESULT marker in ego-browser output")
}

fn log_audit(
    audit_path: &Path,
    alias: &str,
    origin: Option<&str>,
    outcome: &str,
    detail: Option<&str>,
) {
    let _ = append_audit(
        audit_path,
        &AuditEvent {
            ts: Utc::now(),
            action: "blind_fill".into(),
            alias: alias.into(),
            origin: origin.map(str::to_string),
            outcome: outcome.into(),
            detail: detail.map(str::to_string),
        },
    );
}

fn build_preflight_script(
    space: &str,
    page: &str,
    user_sel: Option<&str>,
    pass_sel: Option<&str>,
    totp_sel: Option<&str>,
    submit_sel: Option<&str>,
) -> Result<String> {
    let cfg = serde_json::json!({
        "space": space,
        "page": page,
        "userSel": user_sel,
        "passSel": pass_sel,
        "totpSel": totp_sel,
        "submitSel": submit_sel,
        "prefix": RESULT_PREFIX,
    });
    let cfg_json = serde_json::to_string(&cfg)?;

    Ok(format!(
        r#"
const cfg = {cfg_json};
try {{
  const task = await useTaskSpace(cfg.space);
  const page = task.page(cfg.page);
  const url = await page.url();
  const inspect = await page.evaluate((c) => {{
    function checkInput(sel) {{
      if (!sel) return null;
      let el = null;
      try {{ el = document.querySelector(sel); }} catch {{ return {{ found: false, visible: false, tag: "", input_type: "", disabled: false, readonly: false, form_action: null }}; }}
      if (!el) return {{ found: false, visible: false, tag: "", input_type: "", disabled: false, readonly: false, form_action: null }};
      const r = el.getBoundingClientRect();
      const style = window.getComputedStyle(el);
      const visible = r.width > 0 && r.height > 0 && style.visibility !== "hidden" && style.display !== "none";
      const form = el.form || el.closest("form");
      let formAction = null;
      if (form && form.getAttribute("action")) {{
        try {{ formAction = new URL(form.getAttribute("action"), location.href).href; }} catch {{ formAction = form.getAttribute("action"); }}
      }}
      return {{
        found: true,
        visible,
        tag: (el.tagName || "").toUpperCase(),
        input_type: ((el.type || el.getAttribute("type") || "text") + "").toLowerCase(),
        disabled: Boolean(el.disabled),
        readonly: Boolean(el.readOnly),
        form_action: formAction,
      }};
    }}
    let submitFound = false;
    if (c.submitSel) {{
      try {{ submitFound = Boolean(document.querySelector(c.submitSel)); }} catch {{ submitFound = false; }}
    }}
    return {{
      user: checkInput(c.userSel),
      pass: checkInput(c.passSel),
      totp: checkInput(c.totpSel),
      submit_found: submitFound,
    }};
  }}, cfg);
  console.log(cfg.prefix + JSON.stringify({{ ok: true, url, ...inspect }}));
}} catch (err) {{
  console.log(cfg.prefix + JSON.stringify({{ ok: false, error: (err && err.name) ? err.name : "PREFLIGHT_ERROR" }}));
}}
"#
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_inject_script(
    space: &str,
    page: &str,
    expected_origin: &str,
    record: &AliasRecord,
    user_sel: Option<&str>,
    pass_sel: Option<&str>,
    totp_sel: Option<&str>,
    submit_sel: Option<&str>,
    input_mode: InputMode,
    socket_path: &Path,
    nonce: &str,
) -> Result<String> {
    let cfg = serde_json::json!({
        "space": space,
        "page": page,
        "expectedOrigin": expected_origin,
        "allowedOrigins": record.allowed_origins,
        "userSel": user_sel,
        "passSel": pass_sel,
        "totpSel": totp_sel,
        "submitSel": submit_sel,
        "inputMode": input_mode.as_str(),
        "socketPath": socket_path.to_string_lossy(),
        "nonce": nonce,
        "prefix": RESULT_PREFIX,
    });
    let cfg_json = serde_json::to_string(&cfg)?;

    Ok(format!(
        r#"
const cfg = {cfg_json};
const net = await import("node:net");

function fetchFromOneShotSocket(socketPath, nonce) {{
  return new Promise((resolve, reject) => {{
    const sock = net.createConnection(socketPath);
    let buf = "";
    const timer = setTimeout(() => {{
      sock.destroy();
      reject(new Error("SOCKET_TIMEOUT"));
    }}, 8000);
    sock.on("connect", () => {{
      sock.write(JSON.stringify({{ nonce }}) + "\n");
    }});
    sock.on("data", (chunk) => {{
      buf += chunk.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl !== -1) {{
        clearTimeout(timer);
        const line = buf.slice(0, nl);
        sock.end();
        try {{ resolve(JSON.parse(line)); }} catch {{ reject(new Error("SOCKET_PARSE_ERROR")); }}
      }}
    }});
    sock.on("error", () => {{
      clearTimeout(timer);
      reject(new Error("SOCKET_ERROR"));
    }});
  }});
}}

async function blindFillField(page, selector, secretValue, mode) {{
  const cssSel = selector.startsWith("css=") || selector.startsWith("loc=") || selector.startsWith("@") ? selector : ("css=" + selector);
  if (mode === "fill" || mode === "auto") {{
    try {{
      await page.fill(cssSel, secretValue, {{ clearFirst: true, timeout: 4000 }});
      const len = await page.evaluate((s) => {{
        const el = document.querySelector(s);
        return el ? (el.value || "").length : 0;
      }}, selector);
      if (len > 0) return true;
      if (mode === "fill") return false;
    }} catch {{
      if (mode === "fill") return false;
    }}
  }}
  // Fallback / insert-text mode (ideal for Naver, React, custom IME/keyboard listeners)
  await page.focus(cssSel, {{ timeout: 4000 }});
  await page.keyboard.press("Meta+a");
  await page.keyboard.press("Backspace");
  await page.keyboard.insertText(secretValue);
  const len = await page.evaluate((s) => {{
    const el = document.querySelector(s);
    return el ? (el.value || "").length : 0;
  }}, selector);
  return len > 0;
}}

try {{
  const task = await useTaskSpace(cfg.space);
  const page = task.page(cfg.page);

  // TOCTOU Gate 1: Re-verify exact origin right before fetching secret
  const currentUrl = await page.url();
  const currentOrigin = new URL(currentUrl).origin.toLowerCase();
  if (currentOrigin !== cfg.expectedOrigin.toLowerCase() || !cfg.allowedOrigins.includes(currentOrigin)) {{
    console.log(cfg.prefix + JSON.stringify({{ ok: false, code: "TOCTOU_ORIGIN_MISMATCH" }}));
    process.exit(0);
  }}

  // TOCTOU Gate 2: Re-verify password selector is STILL <input type="password">
  if (cfg.passSel) {{
    const stillPassword = await page.evaluate((sel) => {{
      const el = document.querySelector(sel);
      return Boolean(el && el.tagName === "INPUT" && (el.type || "").toLowerCase() === "password" && !el.disabled && !el.readOnly);
    }}, cfg.passSel);
    if (!stillPassword) {{
      console.log(cfg.prefix + JSON.stringify({{ ok: false, code: "TOCTOU_NOT_PASSWORD_FIELD" }}));
      process.exit(0);
    }}
  }}

  // Fetch credentials strictly in local Node memory via one-shot same-UID Unix socket
  const creds = await fetchFromOneShotSocket(cfg.socketPath, cfg.nonce);
  const filled = [];

  if (cfg.userSel && typeof creds.username === "string") {{
    const ok = await blindFillField(page, cfg.userSel, creds.username, cfg.inputMode);
    if (!ok) {{
      console.log(cfg.prefix + JSON.stringify({{ ok: false, code: "FILL_USERNAME_FAILED" }}));
      process.exit(0);
    }}
    filled.push("username");
  }}

  if (cfg.passSel && typeof creds.password === "string") {{
    const ok = await blindFillField(page, cfg.passSel, creds.password, cfg.inputMode);
    if (!ok) {{
      console.log(cfg.prefix + JSON.stringify({{ ok: false, code: "FILL_PASSWORD_FAILED" }}));
      process.exit(0);
    }}
    filled.push("password");
  }}

  if (cfg.totpSel && typeof creds.totp === "string") {{
    const ok = await blindFillField(page, cfg.totpSel, creds.totp, cfg.inputMode);
    if (!ok) {{
      console.log(cfg.prefix + JSON.stringify({{ ok: false, code: "FILL_TOTP_FAILED" }}));
      process.exit(0);
    }}
    filled.push("totp");
  }}

  let submitted = false;
  if (cfg.submitSel) {{
    const cssSubmit = cfg.submitSel.startsWith("css=") || cfg.submitSel.startsWith("loc=") || cfg.submitSel.startsWith("@")
      ? cfg.submitSel
      : ("css=" + cfg.submitSel);
    await page.click(cssSubmit, {{ timeout: 4000 }});
    submitted = true;
  }}

  // NEVER return or log any credential values!
  console.log(cfg.prefix + JSON.stringify({{ ok: true, filled, submitted }}));
}} catch (_err) {{
  // Intentionally omit raw error message so no secret can ever leak in stack traces
  console.log(cfg.prefix + JSON.stringify({{ ok: false, code: "BLIND_INJECT_RUNTIME_ERROR" }}));
}}
"#
    ))
}
