# Contributing to `ego-keyfill`

Thank you for helping make AI browser automation safer!

## Development Setup

```bash
git clone https://github.com/sanda-kr/ego-keyfill.git
cd ego-keyfill
cargo test
cargo clippy --all-targets -- -D warnings
```

## Security Invariants (Mandatory for All PRs)

Every pull request MUST preserve these invariants:
1. **Never add a secret readback / export command or MCP tool.**
2. **Never pass secrets through CLI argv, environment variables, temp files, or embedded JS source.**
3. **Never weaken origin allowlist, `<input type="password">`, cross-origin form action, or loopback-only CDP guards.**
4. **Never log plaintext secrets in errors, debug prints, or audit files.**
5. **All unit tests and `cargo clippy --all-targets -- -D warnings` must pass with zero warnings.**

## Good First Issues
- Native interactive confirmation dialogs for Linux (`zenity` / `kdialog`) and Windows (`MessageBoxW`)
- Passkey / WebAuthn detection hints so agents hand off immediately when passwordless login is required
- Additional browser automation adapters while keeping zero-exposure guarantees intact
