use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use ego_keyfill::audit::{AuditEvent, append_audit, default_audit_path, read_recent_audit};
use ego_keyfill::cdp_driver::{CdpFillRequest, execute_cdp_blind_fill};
use ego_keyfill::ego_driver::{BlindFillRequest, InputMode, execute_blind_fill};
use ego_keyfill::keychain::{OsKeychainStore, SecretKind, SecretStore};
use ego_keyfill::mcp::run_mcp_stdio;
use ego_keyfill::origin::{canonicalize_allowed_origin, mask_username_hint, validate_alias};
use ego_keyfill::registry::{AliasRecord, Registry};
use ego_keyfill::socket_handoff::OneShotSocketServer;
use ego_keyfill::totp::generate_totp_now;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "ego-keyfill",
    version,
    about = "Zero-LLM-exposure local macOS Keychain blind autofill CLI & MCP server for ego-browser"
)]
struct Cli {
    /// Override config directory (default: ~/.config/ego-keyfill)
    #[arg(long, global = true)]
    config_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliInputMode {
    Auto,
    Fill,
    InsertText,
}

impl From<CliInputMode> for InputMode {
    fn from(m: CliInputMode) -> Self {
        match m {
            CliInputMode::Auto => InputMode::Auto,
            CliInputMode::Fill => InputMode::Fill,
            CliInputMode::InsertText => InputMode::InsertText,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Register a login alias directly in macOS Keychain (interactive hidden TTY prompt; never accepts --password via argv)
    Add {
        /// Short alias name (e.g. naver-personal, naver-sanda)
        alias: String,

        /// Allowed HTTPS origin(s), repeatable (e.g. --origin https://nid.naver.com)
        #[arg(long = "origin", required = true)]
        origins: Vec<String>,

        /// Human & AI-agent description of WHEN to use this account (e.g. "Work GitHub account for OSS releases")
        #[arg(short = 'd', long = "description")]
        description: Option<String>,

        /// Optional routing tags, repeatable (e.g. --tag personal --tag brandconnect)
        #[arg(long = "tag")]
        tags: Vec<String>,

        /// Permit http://localhost or http://127.0.0.1 origins (local dev/testing only)
        #[arg(long)]
        allow_localhost: bool,

        /// Username / login ID (stored in Keychain; omitted -> interactive prompt)
        #[arg(long)]
        username: Option<String>,

        /// Also store a Base32 TOTP 2FA secret in Keychain (prompted interactively, hidden)
        #[arg(long)]
        totp: bool,

        /// Skip macOS confirmation popup on fill (default: confirmation dialog is REQUIRED)
        #[arg(long)]
        no_confirm: bool,

        /// Default CSS selector for username input (e.g. '#id')
        #[arg(long)]
        user_selector: Option<String>,

        /// Default CSS selector for <input type="password"> (e.g. '#pw')
        #[arg(long)]
        pass_selector: Option<String>,

        /// Default CSS selector for 6-digit TOTP input
        #[arg(long)]
        totp_selector: Option<String>,

        /// Default CSS selector for submit button (e.g. '#log\.login')
        #[arg(long)]
        submit_selector: Option<String>,
    },

    /// Update an existing alias (username, description, tags, origins, selectors) WITHOUT re-typing password unless --password is set
    Update {
        alias: String,

        /// Replace username / login ID in Keychain (no password re-entry needed!)
        #[arg(long)]
        username: Option<String>,

        /// Update description telling AI agents when to choose this account
        #[arg(short = 'd', long = "description")]
        description: Option<String>,

        /// Replace tags (repeatable)
        #[arg(long = "tag")]
        tags: Vec<String>,

        /// Add an allowed origin (repeatable)
        #[arg(long = "add-origin")]
        add_origins: Vec<String>,

        /// Remove an allowed origin (repeatable)
        #[arg(long = "remove-origin")]
        remove_origins: Vec<String>,

        /// Prompt interactively (hidden TTY) to rotate the stored password
        #[arg(long)]
        password: bool,

        /// Prompt interactively (hidden TTY) to set/rotate TOTP Base32 secret
        #[arg(long)]
        totp: bool,

        /// Require macOS confirmation popup on fill
        #[arg(long, conflicts_with = "no_confirm")]
        confirm: bool,

        /// Disable macOS confirmation popup on fill
        #[arg(long, conflicts_with = "confirm")]
        no_confirm: bool,

        #[arg(long)]
        user_selector: Option<String>,

        #[arg(long)]
        pass_selector: Option<String>,

        #[arg(long)]
        totp_selector: Option<String>,

        #[arg(long)]
        submit_selector: Option<String>,
    },

    /// List all registered aliases with purpose description, tags & origins (NEVER outputs passwords)
    List {
        /// Render as a compact human table instead of JSON
        #[arg(long)]
        table: bool,
    },

    /// Find matching aliases for a browser URL (+ optional purpose/tag filter) so agents pick the exact account on multi-account sites
    Match {
        /// Full browser page URL (e.g. https://nid.naver.com/nidlogin.login)
        #[arg(long)]
        url: String,

        /// Optional keyword matching alias, description, or tags (e.g. "개인", "법인", "브랜드")
        #[arg(short = 'q', long)]
        query: Option<String>,
    },

    /// Blindly inject Keychain credentials into an active ego-browser page or local Chrome CDP tab without exposing secrets to the LLM
    Fill {
        /// ego-browser TaskSpace name (required when not using --cdp-url)
        #[arg(long, conflicts_with = "cdp_url")]
        space: Option<String>,

        /// Page label inside the ego-browser TaskSpace (e.g. p1)
        #[arg(long, default_value = "p1")]
        page: String,

        /// Local loopback Chrome DevTools Protocol endpoint (e.g. http://127.0.0.1:9222 or ws://127.0.0.1:9222/devtools/page/...)
        #[arg(long, conflicts_with = "space")]
        cdp_url: Option<String>,

        /// Optional URL substring filter when choosing among multiple tabs in --cdp-url mode
        #[arg(long)]
        tab_url_contains: Option<String>,

        /// Registered alias name
        #[arg(long)]
        alias: String,

        /// CSS selector for username input (overrides alias default)
        #[arg(long)]
        user_selector: Option<String>,

        /// CSS selector for <input type="password"> (overrides alias default)
        #[arg(long)]
        pass_selector: Option<String>,

        /// CSS selector for TOTP 6-digit input (overrides alias default)
        #[arg(long)]
        totp_selector: Option<String>,

        /// Optional CSS selector to click after filling
        #[arg(long)]
        submit_selector: Option<String>,

        /// Input method: auto (fill then insertText fallback), fill, or insert-text
        #[arg(long, value_enum, default_value_t = CliInputMode::Auto)]
        input_mode: CliInputMode,

        /// Do not fill username
        #[arg(long)]
        skip_username: bool,

        /// Do not fill password
        #[arg(long)]
        skip_password: bool,

        /// Compute and inject current 6-digit TOTP code
        #[arg(long)]
        with_totp: bool,

        /// Optional --ego-server-name forwarded to ego-browser
        #[arg(long)]
        ego_server_name: Option<String>,
    },

    /// Delete an alias from both macOS Keychain and the local registry
    Remove { alias: String },

    /// Show recent blind-fill audit log events (zero secrets)
    Audit {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },

    /// Start a stdio JSON-RPC 2.0 MCP server for Antigravity / Claude Code / Cursor / Codex / Hermes
    Mcp,

    /// Print concise AI-agent usage instructions (safe skill prompt)
    Skill,
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let (registry_path, audit_path) = match cli.config_dir {
        Some(dir) => (dir.join("registry.json"), dir.join("audit.jsonl")),
        None => (Registry::default_path()?, default_audit_path()?),
    };
    let socket_dir = OneShotSocketServer::default_socket_dir()?;
    let store = OsKeychainStore::new();

    match cli.command {
        Commands::Add {
            alias,
            origins,
            description,
            tags,
            allow_localhost,
            username,
            totp,
            no_confirm,
            user_selector,
            pass_selector,
            totp_selector,
            submit_selector,
        } => {
            validate_alias(&alias)?;
            if !io::stdin().is_terminal() {
                bail!(
                    "'ego-keyfill add' requires an interactive terminal (TTY) so passwords are never echoed into agent logs or shell history"
                );
            }

            let resolved_username = match username {
                Some(u) => u,
                None => prompt_line("Username / Login ID (leave empty to skip): ")?,
            };
            let resolved_description = match description {
                Some(d) => d,
                None => prompt_line(
                    "Description for AI agent (when to use this account, e.g. 'Personal GitHub - OSS maintainer'): ",
                )?,
            };

            let password = Zeroizing::new(
                rpassword::prompt_password("Password (hidden, stored in macOS Keychain): ")
                    .context("failed reading hidden password")?,
            );
            let password_confirm = Zeroizing::new(
                rpassword::prompt_password("Confirm password: ")
                    .context("failed reading confirmation password")?,
            );
            if password.as_str() != password_confirm.as_str() {
                bail!("passwords did not match");
            }
            if password.is_empty() && !totp {
                bail!("password cannot be empty unless storing TOTP only");
            }

            let totp_secret = if totp {
                let s = Zeroizing::new(
                    rpassword::prompt_password(
                        "TOTP Base32 secret (hidden, stored in macOS Keychain): ",
                    )
                    .context("failed reading TOTP secret")?,
                );
                let _ = generate_totp_now(&s)?;
                Some(s)
            } else {
                None
            };

            if !resolved_username.is_empty() {
                store.set(&alias, SecretKind::Username, &resolved_username)?;
            } else {
                store.delete(&alias, SecretKind::Username)?;
            }
            if !password.is_empty() {
                store.set(&alias, SecretKind::Password, &password)?;
            }
            if let Some(ref ts) = totp_secret {
                store.set(&alias, SecretKind::Totp, ts)?;
            }

            let mut reg = Registry::load(&registry_path)?;
            let now = Utc::now();
            let created_at = reg.entries.get(&alias).map(|r| r.created_at).unwrap_or(now);

            let record = AliasRecord {
                alias: alias.clone(),
                description: resolved_description,
                tags,
                allowed_origins: origins,
                allow_localhost,
                username_hint: mask_username_hint(&resolved_username),
                has_username: !resolved_username.is_empty(),
                has_password: !password.is_empty(),
                has_totp: totp_secret.is_some(),
                require_confirm: !no_confirm,
                default_user_selector: user_selector,
                default_pass_selector: pass_selector,
                default_totp_selector: totp_selector,
                default_submit_selector: submit_selector,
                created_at,
                updated_at: now,
            };
            reg.upsert(record.clone())?;
            reg.save(&registry_path)?;

            let _ = append_audit(
                &audit_path,
                &AuditEvent {
                    ts: now,
                    action: "add".into(),
                    alias: alias.clone(),
                    origin: Some(record.allowed_origins.join(",")),
                    outcome: "saved".into(),
                    detail: Some(format!("require_confirm={}", record.require_confirm)),
                },
            );

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "alias": record.alias,
                    "description": record.description,
                    "tags": record.tags,
                    "allowed_origins": record.allowed_origins,
                    "username_hint": record.username_hint,
                    "has_password": record.has_password,
                    "has_totp": record.has_totp,
                    "require_confirm": record.require_confirm,
                    "storage": "macOS Keychain (kr.sanda.ego-keyfill)"
                }))?
            );
        }

        Commands::Update {
            alias,
            username,
            description,
            tags,
            add_origins,
            remove_origins,
            password,
            totp,
            confirm,
            no_confirm,
            user_selector,
            pass_selector,
            totp_selector,
            submit_selector,
        } => {
            validate_alias(&alias)?;
            let mut reg = Registry::load(&registry_path)?;
            let mut record = reg.get(&alias)?.clone();

            if let Some(u) = username {
                let trimmed = u.trim();
                if trimmed.is_empty() {
                    store.delete(&alias, SecretKind::Username)?;
                    record.username_hint.clear();
                    record.has_username = false;
                } else {
                    store.set(&alias, SecretKind::Username, trimmed)?;
                    record.username_hint = mask_username_hint(trimmed);
                    record.has_username = true;
                }
            }

            if password {
                if !io::stdin().is_terminal() {
                    bail!("'--password' rotation requires an interactive terminal (TTY)");
                }
                let pw = Zeroizing::new(rpassword::prompt_password("New password (hidden): ")?);
                let pw2 = Zeroizing::new(rpassword::prompt_password("Confirm new password: ")?);
                if pw.as_str() != pw2.as_str() {
                    bail!("passwords did not match");
                }
                if pw.is_empty() {
                    bail!("new password cannot be empty");
                }
                store.set(&alias, SecretKind::Password, &pw)?;
                record.has_password = true;
            }

            if totp {
                if !io::stdin().is_terminal() {
                    bail!("'--totp' rotation requires an interactive terminal (TTY)");
                }
                let s = Zeroizing::new(rpassword::prompt_password(
                    "New TOTP Base32 secret (hidden): ",
                )?);
                let _ = generate_totp_now(&s)?;
                store.set(&alias, SecretKind::Totp, &s)?;
                record.has_totp = true;
            }

            if let Some(d) = description {
                record.description = d;
            }
            if !tags.is_empty() {
                record.tags = tags;
            }
            for o in add_origins {
                let canon = canonicalize_allowed_origin(&o, record.allow_localhost)?;
                if !record.allowed_origins.contains(&canon) {
                    record.allowed_origins.push(canon);
                }
            }
            for o in remove_origins {
                let canon = canonicalize_allowed_origin(&o, record.allow_localhost).unwrap_or(o);
                record.allowed_origins.retain(|x| x != &canon);
            }
            if confirm {
                record.require_confirm = true;
            } else if no_confirm {
                record.require_confirm = false;
            }
            if let Some(s) = user_selector {
                record.default_user_selector = Some(s);
            }
            if let Some(s) = pass_selector {
                record.default_pass_selector = Some(s);
            }
            if let Some(s) = totp_selector {
                record.default_totp_selector = Some(s);
            }
            if let Some(s) = submit_selector {
                record.default_submit_selector = Some(s);
            }

            record.updated_at = Utc::now();
            reg.upsert(record.clone())?;
            reg.save(&registry_path)?;

            let _ = append_audit(
                &audit_path,
                &AuditEvent {
                    ts: record.updated_at,
                    action: "update".into(),
                    alias: alias.clone(),
                    origin: Some(record.allowed_origins.join(",")),
                    outcome: "updated".into(),
                    detail: Some(format!("require_confirm={}", record.require_confirm)),
                },
            );

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "alias": record.alias,
                    "description": record.description,
                    "tags": record.tags,
                    "allowed_origins": record.allowed_origins,
                    "username_hint": record.username_hint,
                    "has_password": record.has_password,
                    "has_totp": record.has_totp,
                    "require_confirm": record.require_confirm
                }))?
            );
        }

        Commands::List { table } => {
            let reg = Registry::load(&registry_path)?;
            let items: Vec<&AliasRecord> = reg.entries.values().collect();
            if table {
                if items.is_empty() {
                    println!(
                        "No aliases registered. Add one from a terminal: ego-keyfill add <alias> --origin https://..."
                    );
                } else {
                    println!(
                        "{:<20} {:<18} {:<8} {:<26} DESCRIPTION",
                        "ALIAS", "USER_HINT", "CONFIRM", "ORIGINS"
                    );
                    for item in items {
                        println!(
                            "{:<20} {:<18} {:<8} {:<26} {}",
                            item.alias,
                            if item.username_hint.is_empty() {
                                "-"
                            } else {
                                &item.username_hint
                            },
                            if item.require_confirm { "yes" } else { "no" },
                            item.allowed_origins.join(","),
                            if item.description.is_empty() {
                                "-"
                            } else {
                                &item.description
                            }
                        );
                    }
                }
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "aliases": items }))?
                );
            }
        }

        Commands::Match { url, query } => {
            let reg = Registry::load(&registry_path)?;
            let matches = reg.find_for_url(&url, query.as_deref());
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "url": url,
                    "count": matches.len(),
                    "matches": matches
                }))?
            );
        }

        Commands::Fill {
            space,
            page,
            cdp_url,
            tab_url_contains,
            alias,
            user_selector,
            pass_selector,
            totp_selector,
            submit_selector,
            input_mode,
            skip_username,
            skip_password,
            with_totp,
            ego_server_name,
        } => {
            let reg = Registry::load(&registry_path)?;
            let receipt = if let Some(cdp) = cdp_url {
                let req = CdpFillRequest {
                    cdp_url: cdp,
                    tab_url_contains,
                    alias,
                    user_selector,
                    pass_selector,
                    totp_selector,
                    submit_selector,
                    input_mode: input_mode.into(),
                    fill_username: !skip_username,
                    fill_password: !skip_password,
                    fill_totp: with_totp,
                    bypass_confirm_for_test: false,
                };
                execute_cdp_blind_fill(&req, &reg, &store, &audit_path)?
            } else if let Some(sp) = space {
                let req = BlindFillRequest {
                    space: sp,
                    page,
                    alias,
                    user_selector,
                    pass_selector,
                    totp_selector,
                    submit_selector,
                    input_mode: input_mode.into(),
                    fill_username: !skip_username,
                    fill_password: !skip_password,
                    fill_totp: with_totp,
                    ego_server_name,
                    bypass_confirm_for_test: false,
                };
                execute_blind_fill(&req, &reg, &store, &audit_path, &socket_dir)?
            } else {
                bail!("provide either --space <ego-task-space> or --cdp-url http://127.0.0.1:9222");
            };
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }

        Commands::Remove { alias } => {
            validate_alias(&alias)?;
            let mut reg = Registry::load(&registry_path)?;
            let existed = reg.remove(&alias).is_some();
            store.delete(&alias, SecretKind::Username)?;
            store.delete(&alias, SecretKind::Password)?;
            store.delete(&alias, SecretKind::Totp)?;
            reg.save(&registry_path)?;

            let _ = append_audit(
                &audit_path,
                &AuditEvent {
                    ts: Utc::now(),
                    action: "remove".into(),
                    alias: alias.clone(),
                    origin: None,
                    outcome: if existed {
                        "removed".into()
                    } else {
                        "not_found".into()
                    },
                    detail: None,
                },
            );

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "alias": alias,
                    "removed": existed
                }))?
            );
        }

        Commands::Audit { limit } => {
            let events = read_recent_audit(&audit_path, limit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({ "events": events }))?
            );
        }

        Commands::Mcp => {
            run_mcp_stdio(&registry_path, &audit_path, &socket_dir, &store)?;
        }

        Commands::Skill => {
            print!("{}", SKILL_DOC);
        }
    }

    Ok(())
}

const SKILL_DOC: &str = r##"# ego-keyfill — Zero-LLM-Exposure Local Keychain Blind Autofill

Use `ego-keyfill` whenever a browser login is required inside `ego-browser` (ego-lite) and the user has stored credentials locally in macOS Keychain.

## Multi-Account Routing Rules
- NEVER ask the user to paste plaintext passwords into chat.
- NEVER try to read macOS Keychain directly (`security find-generic-password`, etc.).
- ALWAYS call `ego-keyfill match --url "<current_page_url>"` (or MCP `keyfill_find_for_url`) first to discover all accounts allowed for this site.
- Read each candidate's `description`, `tags`, and `username_hint` to pick the exact right account (e.g. personal vs corporate). If ambiguous, ask the user which alias to use!
- Trigger blind injection with `ego-keyfill fill --space "<space>" --page "<page>" --alias "<alias>"` (or MCP `keyfill_blind_fill`).
- If the site shows a CAPTCHA, Passkey, SMS/app 2FA, or no matching alias exists, hand off control to the user (`task.handOff()`).

## Examples
```bash
# 1. Match accounts for the current login URL (safe metadata + description/tags)
ego-keyfill match --url "https://github.com/login"

# 2a. Blindly fill login form in an active ego-browser task space
ego-keyfill fill --space "work" --page "p1" --alias "github-work"

# 2b. Or blindly fill any Chrome / Playwright tab via local loopback CDP
ego-keyfill fill --cdp-url "http://127.0.0.1:9222" --alias "github-work"
```
"##;
