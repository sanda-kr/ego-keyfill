use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

/// Scrub every sensitive string and common encodings (JSON-escaped, percent-encoded, Base64)
/// from arbitrary subprocess output before any byte can reach stdout/stderr or an LLM context.
pub fn scrub_secrets(input: &str, secrets: &[Zeroizing<String>]) -> String {
    let mut out = input.to_string();
    for secret in secrets {
        let raw = secret.as_str();
        if raw.len() < 3 {
            continue;
        }
        let mut needles: Vec<String> = Vec::with_capacity(5);
        needles.push(raw.to_string());

        if let Ok(json_quoted) = serde_json::to_string(raw) {
            let inner = json_quoted.trim_matches('"');
            if inner != raw && inner.len() >= 3 {
                needles.push(inner.to_string());
            }
        }

        let pct = percent_encode_utf8(raw);
        if pct != raw && pct.len() >= 3 {
            needles.push(pct);
        }

        let b64_std = STANDARD.encode(raw.as_bytes());
        if b64_std.len() >= 4 {
            needles.push(b64_std);
        }
        let b64_url = URL_SAFE.encode(raw.as_bytes());
        if b64_url.len() >= 4 {
            needles.push(b64_url);
        }
        let b64_nopad = URL_SAFE_NO_PAD.encode(raw.as_bytes());
        if b64_nopad.len() >= 4 {
            needles.push(b64_nopad);
        }

        for needle in needles {
            if !needle.is_empty() && out.contains(&needle) {
                out = out.replace(&needle, "[REDACTED]");
            }
        }
    }
    out
}

fn percent_encode_utf8(s: &str) -> String {
    let mut encoded = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            encoded.push(*b as char);
        } else {
            encoded.push_str(&format!("%{:02X}", b));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_raw_base64_and_urlencoded_variants() {
        let secret = Zeroizing::new("S3cr3t!Pass@2026".to_string());
        let b64 = STANDARD.encode(secret.as_bytes());
        let pct = percent_encode_utf8(&secret);
        let raw_log = format!("err raw={} b64={b64} pct={pct} safe=ok", secret.as_str());
        let cleaned = scrub_secrets(&raw_log, &[secret]);
        assert!(!cleaned.contains("S3cr3t"));
        assert!(!cleaned.contains(&b64));
        assert!(!cleaned.contains(&pct));
        assert!(cleaned.contains("safe=ok"));
        assert_eq!(cleaned.matches("[REDACTED]").count(), 3);
    }
}
