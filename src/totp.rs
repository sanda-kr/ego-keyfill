use anyhow::{Result, bail};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

/// Generate a standard 6-digit RFC 6238 TOTP code (30s period, SHA-1) from a Base32 secret.
pub fn generate_totp_now(base32_secret: &str) -> Result<Zeroizing<String>> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("system clock error: {e}"))?
        .as_secs();
    generate_totp_at(base32_secret, now, 30, 6)
}

pub fn generate_totp_at(
    base32_secret: &str,
    unix_secs: u64,
    period: u64,
    digits: u32,
) -> Result<Zeroizing<String>> {
    let cleaned: String = base32_secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        bail!("empty TOTP secret");
    }
    let key = Zeroizing::new(
        BASE32_NOPAD
            .decode(cleaned.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid Base32 TOTP secret"))?,
    );

    let counter = unix_secs / period;
    let mut mac = HmacSha1::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("HMAC initialization failed"))?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let modulo = 10u32.pow(digits);
    let code = binary % modulo;
    Ok(Zeroizing::new(format!(
        "{:0width$}",
        code,
        width = digits as usize
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_test_vector() {
        // RFC 6238 Appendix B: ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(
            generate_totp_at(secret, 59, 30, 8).unwrap().as_str(),
            "94287082"
        );
        assert_eq!(
            generate_totp_at(secret, 1111111109, 30, 8)
                .unwrap()
                .as_str(),
            "07081804"
        );
        assert_eq!(
            generate_totp_at(secret, 59, 30, 6).unwrap().as_str(),
            "287082"
        );
    }
}
