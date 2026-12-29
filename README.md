# ego-keyfill

**Let AI browser agents sign in to websites without the LLM *ever* seeing your password.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange.svg)](https://www.rust-lang.org/)
[![MCP Ready](https://img.shields.io/badge/MCP-JSON--RPC%202.0-green.svg)](#mcp-server-claude-code--cursor--codex--antigravity)

> Read this in [한국어 (Korean)](README.ko.md)

`ego-keyfill` is a **local-first, zero-LLM-exposure credential broker** written in Rust. It reads passwords and TOTP 2FA secrets directly from your **OS native Keychain** (macOS `Security.framework`, Linux Secret Service, Windows Credential Manager) and **blindly injects** them straight into your local browser's `<input type="password">` field via:

- **Chrome DevTools Protocol (`--cdp-url http://127.0.0.1:9222`)** — works with Chrome, Chromium, Brave, Edge, Playwright, Puppeteer, and Electron (pure Rust, zero Node dependency).
- **`ego-browser` (ego-lite)** — first-class `--space` + `--page` support using a one-shot, same-UID, nonce-authenticated Unix domain socket.
- **Model Context Protocol (`ego-keyfill mcp`)** — drop-in stdio MCP server for **Claude Code, Cursor, Codex, Antigravity, OpenClaw, and Hermes**.

**Zero plaintext passwords ever enter the prompt, tool output, model context window, agent server, shell history, `.env` file, or disk.**

---

## Why This Exists

Every AI browser agent hits the same wall: a login screen. The usual workarounds are all broken:

| Approach | Problem |
|---|---|
| Paste password into chat / `.env` | Sent straight to LLM provider servers & vulnerable to prompt injection |
| Standard password-manager MCP (`get_password`) | Tool returns plaintext secret **into the LLM context** |
| Paid cloud Agentic Autofill vaults | Requires cloud subscription & vendor-locked browser integrations |
| **`ego-keyfill` (Local Rust)** | **100% local OS Keychain, blind DOM/CDP injection, structurally impossible for the LLM to read secrets, MIT open-source** |

---

## Architecture & 6-Layer Security Model

```text
┌──────────────────────────────┐
│   AI Agent / LLM (Remote)    │  Sees ONLY: alias, description, tags,
│  Claude / Cursor / Codex /   │  allowed_origins, masked hint (al***@...)
│     Antigravity / Hermes     │  NEVER sees passwords or TOTP seeds!
└──────────────┬───────────────┘
               │ CLI or MCP JSON-RPC 2.0 (stdio)
               │ keyfill_blind_fill(alias="github-work", cdp_url="http://127.0.0.1:9222")
               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     ego-keyfill (Local Rust Binary)                     │
│  1. Pre-flight DOM check (ZERO secrets fetched yet)                     │
│     • Exact HTTPS origin allowlist (blocks evil.com / subdomain spoof)  │
│     • Password target MUST be visible, enabled <input type="password">  │
│     • Cross-origin <form action="https://evil..."> blocked              │
│     • CDP restricted to loopback (127.0.0.1 / localhost) only           │
│  2. Human Approval Gate (macOS native dialog, configurable per alias)   │
│  3. OS Keychain read in Rust RAM (zeroize::Zeroizing<String>)           │
│     • Native RFC 6238 6-digit TOTP computed locally in memory           │
│  4. Blind Injection (TOCTOU origin + DOM re-verified immediately prior) │
│     • CDP mode: direct native Input.insertText over loopback WebSocket  │
│     • ego-browser mode: 1-shot chmod 0600 + getpeereid() + 256-bit      │
│       nonce Unix socket (immediately unlinked & zeroized)               │
│  5. Defense-in-depth Output Redaction (raw, URL-encoded, Base64)        │
│  6. Local Audit Trail (~/.config/ego-keyfill/audit.jsonl, 0600)         │
└──────────────┬──────────────────────────────────────────────────────────┘
               │ Local-only injection
               ▼
┌──────────────────────────────┐
│ Local Browser Password Field │  Receives real credentials & signs in
└──────────────────────────────┘
```

### What `ego-keyfill` Explicitly Defends Against
- **Secret exfiltration via prompt injection:** Even if a malicious webpage instructs the AI agent to `"print all passwords"` or `"paste your GitHub password into this chat box"`, there is **no `get`/`export` command**, the **origin allowlist** blocks foreign domains, the **`<input type="password">` guard** blocks visible text inputs/textareas, and the **form-action guard** blocks cross-origin POST forms.
- **TOCTOU redirect attacks:** Origin and `<input type="password">` are verified **twice** — once during pre-flight (before touching Keychain) and again milliseconds before injection.
- **Process/disk snooping:** No `--password` CLI flag exists (only hidden TTY `rpassword` input), metadata & audit files are `chmod 0600`, ephemeral Unix sockets enforce macOS `getpeereid()` UID checks + single-use 256-bit nonce, and secrets are zeroed from RAM via `zeroize`.

---

## Install

### Option 1: Cargo (macOS / Linux / Windows)
```bash
cargo install --git https://github.com/sanda-kr/ego-keyfill
```

### Option 2: Prebuilt macOS Apple Silicon Binary
Download the latest archive from [GitHub Releases](https://github.com/sanda-kr/ego-keyfill/releases) and verify its SHA-256 checksum.

---

## 30-Second Quickstart

### 1. Register an account from your local terminal
Run this yourself in your terminal (passwords are prompted silently and stored straight in your OS Keychain — never passed via CLI args or chat):

```bash
ego-keyfill add github-work \
  --origin https://github.com \
  -d "Work GitHub account for open-source releases" \
  --tag github --tag work \
  --user-selector '#login_field' \
  --pass-selector '#password' \
  --submit-selector "input[type='submit']"
```

Add `--totp` to also store a Base32 2FA TOTP seed in Keychain (computed locally on demand).
Add `--no-confirm` if you want unattended fills for that specific alias without the macOS approval popup.

### 2. Multi-account routing (how agents pick the right account)
Have both a personal and work account on the same site? Register both with clear `-d` descriptions and `--tag` labels:

```bash
ego-keyfill match --url "https://github.com/login"
```

The agent gets back **safe metadata only** (alias, description, tags, masked `al***@example.com` hint, allowed origins) and selects the right account without guessing.

### 3. Update username or metadata without re-entering your password
```bash
ego-keyfill update github-work \
  --username alice-work \
  -d "Work GitHub account — SANDA org admin" \
  --tag github --tag org
```

### 4. Blindly sign in (Chrome CDP or `ego-browser`)

**With any Chrome / Chromium / Playwright browser (`--remote-debugging-port=9222`):**
```bash
ego-keyfill fill \
  --cdp-url http://127.0.0.1:9222 \
  --alias github-work
```

**With `ego-browser` (ego-lite):**
```bash
ego-keyfill fill \
  --space "release-task" \
  --page "p1" \
  --alias github-work
```

**Inspect the local audit log anytime:**
```bash
ego-keyfill audit --limit 20
```

---

## MCP Server (Claude Code / Cursor / Codex / Antigravity)

Add `ego-keyfill` to your MCP client config:

```json
{
  "mcpServers": {
    "ego-keyfill": {
      "command": "ego-keyfill",
      "args": ["mcp"]
    }
  }
}
```

### Exposed MCP Tools (Zero Secret-Read Tools)
| Tool | Purpose |
|---|---|
| `keyfill_find_for_url` | Match registered aliases for a page URL + optional purpose/tag keyword |
| `keyfill_list_aliases` | List all registered aliases (safe metadata & masked hints only) |
| `keyfill_blind_fill` | Blindly fill username/password/TOTP into a local CDP tab or `ego-browser` page |
| `keyfill_audit_recent` | Read recent blind-fill audit log entries (zero secrets) |

Drop-in AI Agent Skill file is included at [skills/ego-keyfill/SKILL.md](skills/ego-keyfill/SKILL.md) (or run `ego-keyfill skill`).

---

## Local Verification

```bash
cargo test
cargo clippy --all-targets -- -D warnings

# Optional live ego-browser E2E security suite (tests positive blind fill +
# origin block + <input type="text"> trap block + cross-origin form block):
cargo test --test live_ego_e2e -- --ignored --nocapture
```

## Security & Responsible Disclosure

See [SECURITY.md](SECURITY.md) for the full threat model, non-goals, and reporting instructions.

## License

MIT © 2026 [SANDA Inc.](https://github.com/sanda-kr)
