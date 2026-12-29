---
name: ego-keyfill
description: Blindly inject local OS Keychain credentials into Chrome CDP or ego-browser login forms without ever exposing plaintext passwords or TOTP secrets to the AI agent or LLM server.
---

# ego-keyfill

Use `ego-keyfill` whenever a browser automation task hits a login screen and the user has stored credentials locally in their OS Keychain.

## Strict Rules
1. **NEVER** ask the user to paste plaintext passwords into chat.
2. **NEVER** attempt to read the OS Keychain directly (`security find-generic-password`, etc.).
3. **ALWAYS** query available aliases for the current page URL first:
   - CLI: `ego-keyfill match --url "<current_url>"`
   - MCP: `keyfill_find_for_url(url="<current_url>")`
4. On multi-account sites, inspect each candidate's `description`, `tags`, and `username_hint` to pick the exact right alias. If ambiguous, ask the user which alias to use.
5. Trigger blind injection:
   - Chrome / Playwright CDP: `ego-keyfill fill --cdp-url "http://127.0.0.1:9222" --alias "<alias>"`
   - `ego-browser` (ego-lite): `ego-keyfill fill --space "<space>" --page "<page>" --alias "<alias>"`
   - MCP: `keyfill_blind_fill(...)`
6. If the site presents a CAPTCHA, Passkey, SMS/app 2FA, or no matching alias exists, hand off control to the user immediately.
