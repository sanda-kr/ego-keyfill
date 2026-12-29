use anyhow::{Result, bail};
use url::Url;

/// Validate an alias slug (safe identifier for CLI, Keychain accounts, and MCP).
pub fn validate_alias(alias: &str) -> Result<()> {
    if alias.is_empty() || alias.len() > 64 {
        bail!("alias must be 1..=64 characters");
    }
    let bytes = alias.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        bail!("alias must start with lowercase ASCII letter or digit");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("alias may only contain lowercase ASCII letters, digits, '.', '_', '-'");
    }
    Ok(())
}

/// Canonicalize an allowed origin entry.
/// Only `https://host[:port]` is accepted unless `allow_localhost` is true (which additionally permits
/// `http://localhost[:port]` and `http://127.0.0.1[:port]` for local testing).
pub fn canonicalize_allowed_origin(raw: &str, allow_localhost: bool) -> Result<String> {
    let parsed =
        Url::parse(raw.trim()).map_err(|e| anyhow::anyhow!("invalid origin URL '{raw}': {e}"))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("origin must not contain userinfo");
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        bail!("origin must not contain a path (use scheme + host + optional port only)");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("origin must not contain query or fragment");
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("origin must include a host"))?
        .to_ascii_lowercase();

    match parsed.scheme() {
        "https" => {}
        "http" if allow_localhost && matches!(host.as_str(), "localhost" | "127.0.0.1") => {}
        other => {
            bail!(
                "unsupported scheme '{other}': only https:// origins are allowed (use --allow-localhost for local http dev)"
            );
        }
    }

    Ok(format_origin(parsed.scheme(), &host, parsed.port()))
}

/// Extract canonical `scheme://host[:port]` from a full page URL.
pub fn extract_page_origin(page_url: &str, allow_localhost: bool) -> Result<String> {
    let parsed =
        Url::parse(page_url.trim()).map_err(|e| anyhow::anyhow!("invalid page URL: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("page URL has no host"))?
        .to_ascii_lowercase();

    match parsed.scheme() {
        "https" => {}
        "http" if allow_localhost && matches!(host.as_str(), "localhost" | "127.0.0.1") => {}
        other => bail!("page scheme '{other}' is not permitted for credential injection"),
    }

    Ok(format_origin(parsed.scheme(), &host, parsed.port()))
}

fn format_origin(scheme: &str, host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    }
}

/// Exact origin match against an alias's allowlist.
pub fn is_origin_allowed(
    page_url: &str,
    allowed_origins: &[String],
    allow_localhost: bool,
) -> Result<String> {
    let origin = extract_page_origin(page_url, allow_localhost)?;
    if allowed_origins.iter().any(|a| a == &origin) {
        Ok(origin)
    } else {
        bail!(
            "origin '{origin}' is NOT in allowed_origins [{}]",
            allowed_origins.join(", ")
        )
    }
}

/// Verify that a form's resolved action URL does not exfiltrate credentials to an untrusted origin.
pub fn is_form_action_allowed(
    page_origin: &str,
    form_action_resolved: Option<&str>,
    allowed_origins: &[String],
    allow_localhost: bool,
) -> Result<()> {
    let Some(action) = form_action_resolved else {
        return Ok(());
    };
    let trimmed = action.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let action_origin = extract_page_origin(trimmed, allow_localhost)
        .map_err(|e| anyhow::anyhow!("form action URL blocked: {e}"))?;
    if action_origin == page_origin || allowed_origins.iter().any(|a| a == &action_origin) {
        Ok(())
    } else {
        bail!(
            "form submits to cross-origin target '{action_origin}' which is not allowed (page origin: '{page_origin}')"
        )
    }
}

/// Produce a non-sensitive masked hint for an identifier (safe to expose to an LLM).
pub fn mask_username_hint(username: &str) -> String {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        let prefix: String = local.chars().take(2).collect();
        format!("{prefix}***@{domain}")
    } else {
        let prefix: String = trimmed.chars().take(2).collect();
        format!("{prefix}***")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_validation_rules() {
        assert!(validate_alias("naver-personal").is_ok());
        assert!(validate_alias("sanda.play_01").is_ok());
        assert!(validate_alias("").is_err());
        assert!(validate_alias("-bad").is_err());
        assert!(validate_alias("UpperCase").is_err());
        assert!(validate_alias("a/b").is_err());
        assert!(validate_alias("a b").is_err());
    }

    #[test]
    fn origin_canonicalization_and_matching() {
        let o = canonicalize_allowed_origin("https://NID.Naver.com:443", false).unwrap();
        assert_eq!(o, "https://nid.naver.com");

        assert!(canonicalize_allowed_origin("https://nid.naver.com/login", false).is_err());
        assert!(canonicalize_allowed_origin("http://nid.naver.com", false).is_err());
        assert!(canonicalize_allowed_origin("http://127.0.0.1:8787", false).is_err());
        assert_eq!(
            canonicalize_allowed_origin("http://127.0.0.1:8787", true).unwrap(),
            "http://127.0.0.1:8787"
        );

        let allowed = vec!["https://nid.naver.com".to_string()];
        assert_eq!(
            is_origin_allowed(
                "https://nid.naver.com/nidlogin.login?url=foo",
                &allowed,
                false
            )
            .unwrap(),
            "https://nid.naver.com"
        );
        // Subdomain spoofing and suffix spoofing must fail
        assert!(
            is_origin_allowed("https://nid.naver.com.evil.com/login", &allowed, false).is_err()
        );
        assert!(
            is_origin_allowed(
                "https://evil.com/?next=https://nid.naver.com",
                &allowed,
                false
            )
            .is_err()
        );
        assert!(is_origin_allowed("javascript:alert(1)", &allowed, false).is_err());
    }

    #[test]
    fn form_action_guard() {
        let allowed = vec!["https://nid.naver.com".to_string()];
        assert!(
            is_form_action_allowed(
                "https://nid.naver.com",
                Some("https://nid.naver.com/nidlogin.login"),
                &allowed,
                false
            )
            .is_ok()
        );
        assert!(
            is_form_action_allowed(
                "https://nid.naver.com",
                Some("https://evil.example/steal"),
                &allowed,
                false
            )
            .is_err()
        );
        assert!(is_form_action_allowed("https://nid.naver.com", None, &allowed, false).is_ok());
    }

    #[test]
    fn username_masking() {
        assert_eq!(
            mask_username_hint("alice.dev@example.com"),
            "al***@example.com"
        );
        assert_eq!(mask_username_hint("dev_account"), "de***");
        assert_eq!(mask_username_hint(""), "");
    }
}
