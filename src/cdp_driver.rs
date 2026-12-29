use crate::audit::{AuditEvent, append_audit};
use crate::confirm::confirm_blind_fill;
use crate::ego_driver::{FillReceipt, InputMode};
use crate::keychain::{SecretKind, SecretStore};
use crate::origin::{is_form_action_allowed, is_origin_allowed};
use crate::registry::{AliasRecord, Registry};
use crate::totp::generate_totp_now;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;
use tungstenite::Message;
use url::Url;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct CdpFillRequest {
    /// Loopback CDP endpoint: either HTTP base (e.g. `http://127.0.0.1:9222`) or page WebSocket URL (`ws://127.0.0.1:9222/devtools/page/...`)
    pub cdp_url: String,
    /// Optional URL substring filter when selecting among multiple open CDP tabs
    pub tab_url_contains: Option<String>,
    pub alias: String,
    pub user_selector: Option<String>,
    pub pass_selector: Option<String>,
    pub totp_selector: Option<String>,
    pub submit_selector: Option<String>,
    pub input_mode: InputMode,
    pub fill_username: bool,
    pub fill_password: bool,
    pub fill_totp: bool,
    pub bypass_confirm_for_test: bool,
}

#[derive(Debug, Deserialize)]
struct CdpTargetInfo {
    #[serde(default)]
    r#type: String,
    #[serde(default)]
    url: String,
    #[serde(rename = "webSocketDebuggerUrl")]
    ws_url: Option<String>,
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
struct CdpPreflight {
    url: String,
    user: Option<FieldCheck>,
    pass: Option<FieldCheck>,
    totp: Option<FieldCheck>,
    submit_found: bool,
}

/// Strictly enforce loopback-only CDP endpoints so credentials can NEVER be sent to a remote debugger host.
pub fn validate_loopback_cdp_url(raw: &str) -> Result<Url> {
    let parsed = Url::parse(raw.trim()).with_context(|| format!("invalid CDP URL '{raw}'"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("CDP URL missing host"))?
        .to_ascii_lowercase();
    if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1") {
        bail!(
            "CDP endpoint host '{host}' rejected: only local loopback (127.0.0.1 / localhost) is permitted"
        );
    }
    if !matches!(parsed.scheme(), "http" | "ws") {
        bail!(
            "CDP endpoint scheme '{}' rejected: expected http:// or ws:// on loopback",
            parsed.scheme()
        );
    }
    Ok(parsed)
}

fn fetch_cdp_targets(http_base: &Url) -> Result<Vec<CdpTargetInfo>> {
    let host = http_base.host_str().unwrap_or("127.0.0.1");
    let port = http_base.port().unwrap_or(9222);
    let addr = format!("{host}:{port}");
    let mut stream = TcpStream::connect(&addr)
        .with_context(|| format!("failed connecting to local CDP HTTP endpoint at {addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let req = format!("GET /json/list HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from CDP /json/list"))?;

    serde_json::from_str(body).context("failed parsing CDP /json/list JSON")
}

fn resolve_ws_debugger_url(
    cdp_url: &Url,
    record: &AliasRecord,
    tab_url_contains: Option<&str>,
) -> Result<Url> {
    if cdp_url.scheme() == "ws" {
        return Ok(cdp_url.clone());
    }
    let targets = fetch_cdp_targets(cdp_url)?;
    let candidates: Vec<&CdpTargetInfo> = targets
        .iter()
        .filter(|t| t.r#type == "page" && t.ws_url.is_some())
        .filter(|t| {
            tab_url_contains
                .map(|sub| t.url.contains(sub))
                .unwrap_or(true)
        })
        .collect();

    // Prefer a tab whose origin is already in allowed_origins
    let chosen = candidates
        .iter()
        .find(|t| {
            is_origin_allowed(&t.url, &record.allowed_origins, record.allow_localhost).is_ok()
        })
        .or_else(|| candidates.first())
        .ok_or_else(|| anyhow::anyhow!("no inspectable CDP page tab found at {}", cdp_url))?;

    let ws_raw = chosen
        .ws_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("selected CDP target has no webSocketDebuggerUrl"))?;
    validate_loopback_cdp_url(ws_raw)
}

struct CdpSession {
    socket: tungstenite::WebSocket<TcpStream>,
    next_id: u64,
}

impl CdpSession {
    fn connect(ws_url: &Url) -> Result<Self> {
        let host = ws_url.host_str().unwrap_or("127.0.0.1");
        let port = ws_url.port().unwrap_or(9222);
        let tcp = TcpStream::connect(format!("{host}:{port}"))
            .with_context(|| format!("failed opening TCP stream to CDP {host}:{port}"))?;
        tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
        let (socket, _resp) = tungstenite::client(ws_url.as_str(), tcp)
            .map_err(|e| anyhow::anyhow!("CDP WebSocket handshake failed: {e}"))?;
        Ok(Self { socket, next_id: 1 })
    }

    fn send_cmd(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = Zeroizing::new(serde_json::to_string(&json!({
            "id": id,
            "method": method,
            "params": params
        }))?);
        self.socket
            .send(Message::Text(payload.as_str().into()))
            .map_err(|_| anyhow::anyhow!("CDP send failed for method '{method}'"))?;

        loop {
            let msg = self
                .socket
                .read()
                .map_err(|_| anyhow::anyhow!("CDP read failed awaiting '{method}'"))?;
            if let Message::Text(txt) = msg {
                let parsed: Value = serde_json::from_str(&txt)?;
                if parsed.get("id").and_then(Value::as_u64) == Some(id) {
                    if let Some(err) = parsed.get("error") {
                        let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
                        bail!("CDP error for '{method}' (code {code})");
                    }
                    return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
                }
            }
        }
    }

    fn eval_json<T: for<'de> Deserialize<'de>>(&mut self, expression: &str) -> Result<T> {
        let res = self.send_cmd(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": false
            }),
        )?;
        if res.get("exceptionDetails").is_some() {
            bail!("CDP Runtime.evaluate threw a page exception");
        }
        let val = res
            .pointer("/result/value")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("CDP Runtime.evaluate returned no value"))?;
        serde_json::from_value(val).context("failed deserializing CDP Runtime.evaluate value")
    }
}

/// Pure-Rust zero-LLM-exposure blind credential injection over local Chrome DevTools Protocol (CDP).
/// Works with Chrome, Chromium, Brave, Edge, Playwright, Puppeteer, and Electron apps.
pub fn execute_cdp_blind_fill(
    req: &CdpFillRequest,
    registry: &Registry,
    store: &dyn SecretStore,
    audit_path: &Path,
) -> Result<FillReceipt> {
    let record = registry.get(&req.alias)?;
    let cdp_url = validate_loopback_cdp_url(&req.cdp_url)?;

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

    let ws_url = resolve_ws_debugger_url(&cdp_url, record, req.tab_url_contains.as_deref())?;
    let mut cdp = CdpSession::connect(&ws_url)?;

    // === PHASE 1: Pre-flight inspection (ZERO secrets read yet!) ===
    let preflight_expr = build_preflight_expr(
        user_sel.as_deref(),
        pass_sel.as_deref(),
        totp_sel.as_deref(),
        submit_sel.as_deref(),
    )?;
    let preflight: CdpPreflight = cdp.eval_json(&preflight_expr)?;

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

    // === PHASE 2: Direct in-memory Keychain read & CDP Input.insertText blind injection ===
    // Re-check origin right before reading Keychain (TOCTOU defense)
    let live_url: String = cdp.eval_json("location.href")?;
    let live_origin =
        is_origin_allowed(&live_url, &record.allowed_origins, record.allow_localhost)?;
    if live_origin != verified_origin {
        log_audit(
            audit_path,
            &req.alias,
            Some(&live_origin),
            "denied_origin",
            Some("TOCTOU_ORIGIN_CHANGED"),
        );
        bail!("page origin changed before injection (TOCTOU blocked)");
    }

    let mut filled: Vec<String> = Vec::new();

    if let Some(ref sel) = user_sel {
        let val = store
            .get(&record.alias, SecretKind::Username)?
            .ok_or_else(|| {
                anyhow::anyhow!("username missing in Keychain for '{}'", record.alias)
            })?;
        inject_cdp_field(&mut cdp, sel, &val, false, req.input_mode)?;
        filled.push("username".into());
    }

    if let Some(ref sel) = pass_sel {
        let val = store
            .get(&record.alias, SecretKind::Password)?
            .ok_or_else(|| {
                anyhow::anyhow!("password missing in Keychain for '{}'", record.alias)
            })?;
        inject_cdp_field(&mut cdp, sel, &val, true, req.input_mode)?;
        filled.push("password".into());
    }

    if let Some(ref sel) = totp_sel {
        let seed = store.get(&record.alias, SecretKind::Totp)?.ok_or_else(|| {
            anyhow::anyhow!("TOTP secret missing in Keychain for '{}'", record.alias)
        })?;
        let code = generate_totp_now(&seed)?;
        inject_cdp_field(&mut cdp, sel, &code, false, req.input_mode)?;
        filled.push("totp".into());
    }

    let mut submitted = false;
    if let Some(ref sel) = submit_sel
        && preflight.submit_found
    {
        let sel_json = serde_json::to_string(sel)?;
        let clicked: bool = cdp.eval_json(&format!(
            "(() => {{ const el = document.querySelector({sel_json}); if (!el) return false; el.click(); return true; }})()"
        ))?;
        submitted = clicked;
    }

    log_audit(
        audit_path,
        &req.alias,
        Some(&verified_origin),
        "filled",
        Some(&format!(
            "driver=cdp fields={} submitted={submitted}",
            filled.join(",")
        )),
    );

    Ok(FillReceipt {
        ok: true,
        alias: req.alias.clone(),
        origin: verified_origin,
        filled,
        submitted,
        message: None,
    })
}

fn inject_cdp_field(
    cdp: &mut CdpSession,
    selector: &str,
    secret: &Zeroizing<String>,
    require_password_type: bool,
    _mode: InputMode,
) -> Result<()> {
    let sel_json = serde_json::to_string(selector)?;
    let prep_expr = format!(
        r#"(() => {{
            const el = document.querySelector({sel_json});
            if (!el || el.tagName !== "INPUT" || el.disabled || el.readOnly) return false;
            if ({req_pw} && (el.type || "").toLowerCase() !== "password") return false;
            el.focus();
            const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")?.set;
            if (setter) setter.call(el, ""); else el.value = "";
            el.dispatchEvent(new Event("input", {{ bubbles: true }}));
            return document.activeElement === el;
        }})()"#,
        req_pw = if require_password_type {
            "true"
        } else {
            "false"
        }
    );
    let focused: bool = cdp.eval_json(&prep_expr)?;
    if !focused {
        bail!("failed focusing verified target input for selector '{selector}'");
    }

    // Native CDP Input.insertText injects directly into Blink's editing host (works on React/Vue/Naver/native HTML)
    cdp.send_cmd("Input.insertText", json!({ "text": secret.as_str() }))?;

    // Verify non-empty length without ever reading back the plaintext value!
    let len: usize = cdp.eval_json(&format!(
        "(() => {{ const el = document.querySelector({sel_json}); return el ? (el.value || '').length : 0; }})()"
    ))?;
    if len == 0 {
        bail!("blind CDP Input.insertText left field empty for selector '{selector}'");
    }
    Ok(())
}

fn build_preflight_expr(
    user_sel: Option<&str>,
    pass_sel: Option<&str>,
    totp_sel: Option<&str>,
    submit_sel: Option<&str>,
) -> Result<String> {
    let cfg = serde_json::to_string(&json!({
        "userSel": user_sel,
        "passSel": pass_sel,
        "totpSel": totp_sel,
        "submitSel": submit_sel,
    }))?;
    Ok(format!(
        r#"(() => {{
            const c = {cfg};
            function checkInput(sel) {{
                if (!sel) return null;
                let el = null;
                try {{ el = document.querySelector(sel); }} catch {{ return {{ found: false, visible: false, tag: "", input_type: "", disabled: false, readonly: false, form_action: null }}; }}
                if (!el) return {{ found: false, visible: false, tag: "", input_type: "", disabled: false, readonly: false, form_action: null }};
                const r = el.getBoundingClientRect();
                const st = window.getComputedStyle(el);
                const visible = r.width > 0 && r.height > 0 && st.visibility !== "hidden" && st.display !== "none";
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
                url: location.href,
                user: checkInput(c.userSel),
                pass: checkInput(c.passSel),
                totp: checkInput(c.totpSel),
                submit_found: submitFound,
            }};
        }})()"#
    ))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_cdp_endpoints() {
        assert!(validate_loopback_cdp_url("http://127.0.0.1:9222").is_ok());
        assert!(validate_loopback_cdp_url("ws://localhost:9222/devtools/page/ABC").is_ok());
        assert!(validate_loopback_cdp_url("http://192.168.1.5:9222").is_err());
        assert!(validate_loopback_cdp_url("ws://evil.example:9222/devtools/page/1").is_err());
        assert!(validate_loopback_cdp_url("https://127.0.0.1:9222").is_err());
    }
}
