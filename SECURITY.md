# Security Policy

## Security Model & Guarantees

`ego-keyfill` is designed around a single invariant: **plaintext credentials stored in the local OS Keychain must never be returned to an LLM, MCP client, stdout/stderr, or disk log.**

### Enforced Controls
1. **No Secret Readback API:** Neither the CLI nor the MCP server provides any command or tool to print, export, or return stored passwords or TOTP seeds.
2. **Exact Origin Allowlist + TOCTOU Re-check:** Credentials are only fetched after inspecting the live browser page's `location.href` and verifying exact scheme+host+port membership in `allowed_origins` (HTTPS only, unless `allow_localhost` is explicitly enabled per alias). The origin is re-checked immediately prior to injection.
3. **Loopback-Only CDP:** `--cdp-url` strictly rejects non-loopback hosts (`127.0.0.1`, `localhost`, `::1` only).
4. **Password-Field & Form-Action Guards:** Password injection refuses any target that is not a visible, enabled, non-readonly `<input type="password">`, and blocks forms whose resolved `action` targets an origin outside the page origin / `allowed_origins`.
5. **One-Shot Same-UID Unix Socket (`ego-browser` mode):** Secrets are never embedded in JavaScript source, command-line arguments, or environment variables. On macOS, the temporary `0600` socket verifies `getpeereid() == geteuid()` and a single-use 256-bit random nonce, then immediately unlinks.
6. **Memory Zeroization & Output Scrubbing:** Secrets are wrapped in `zeroize::Zeroizing` in Rust memory, and subprocess output is scrubbed against raw, JSON-escaped, percent-encoded, and Base64 variants before any error or receipt is emitted.
7. **Human-in-the-Loop Approval:** `require_confirm` defaults to `true` on every alias (displaying a native macOS approval dialog with exact alias and origin passed via `osascript` argv).

### Non-Goals & Trust Boundaries
- `ego-keyfill` protects credentials from **remote LLM providers, agent prompt-injection exfiltration, and accidental logging**.
- It does **not** protect against a compromised local browser binary or malicious same-UID local malware that already has full access to your user session / OS Keychain.
- Users should keep `require_confirm: true` on high-value accounts (banking, cloud root, domain registrars) and use dedicated low-privilege accounts for autonomous agent workflows.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Email **official.sanda.kr@gmail.com** with subject `[SECURITY] ego-keyfill: <summary>` and reproduction steps. We will acknowledge within 48 hours.
