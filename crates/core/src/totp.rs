use crate::util::random_bytes;
use hmac::{Hmac, Mac};
use sha1::Sha1;

const B32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const TOTP_PERIOD: i64 = 30;
const TOTP_DIGITS: u32 = 6;

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| {
            !b.is_ascii_whitespace()
                && *b != b'\t'
                && *b != b'\t'
                && *b != b'\r'
                && *b != b'\n'
                && *b != b'\t'
        })
        .collect();
    let mut out = Vec::with_capacity(cleaned.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for b in cleaned {
        if b == b'=' {
            continue;
        }
        let b = b.to_ascii_uppercase();
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'2'..=b'7' => (b - b'2') as u32 + 26,
            _ => return Err("Invalid base32 secret".to_string()),
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn generate_secret() -> String {
    base32_encode(&random_bytes(20))
}

pub fn otpauth_uri(issuer: &str, account: &str, secret: &str) -> String {
    let enc = |s: &str| -> String {
        let mut out = String::new();
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char)
                }
                _ => out.push_str(&format!("%{:02X}", b)),
            }
        }
        out
    };
    let label = format!("{}:{}", enc(issuer), enc(account));
    format!(
        "otpauth://totp/{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        label,
        secret,
        enc(issuer),
        TOTP_DIGITS,
        TOTP_PERIOD
    )
}

fn hotp(secret: &[u8], counter: u64, digits: u32) -> Result<u32, String> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).map_err(|e| e.to_string())?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | digest[offset + 3] as u32;
    let modulus = 10u32.pow(digits);
    Ok(binary % modulus)
}

pub fn code_at(secret: &str, timestamp: i64) -> Result<String, String> {
    let key = base32_decode(secret)?;
    let counter = timestamp.div_euclid(TOTP_PERIOD) as u64;
    let code = hotp(&key, counter, TOTP_DIGITS)?;
    Ok(format!("{:0width$}", code, width = TOTP_DIGITS as usize))
}

pub fn verify(secret: &str, submitted: &str, now: i64) -> bool {
    let cleaned: String = submitted.chars().filter(|c| c.is_ascii_digit()).collect();
    if cleaned.len() != TOTP_DIGITS as usize {
        return false;
    }
    let Ok(key) = base32_decode(secret) else {
        return false;
    };
    let counter = now.div_euclid(TOTP_PERIOD) as u64;
    for delta in -1i64..=1 {
        let c = counter as i64 + delta;
        if c < 0 {
            continue;
        }
        let Ok(expected) = hotp(&key, c as u64, TOTP_DIGITS) else {
            return false;
        };
        let expected = format!("{:0width$}", expected, width = TOTP_DIGITS as usize);
        if expected.as_bytes() == cleaned.as_bytes() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector() {
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(code_at(&secret, 59).unwrap(), "287082");
        assert_eq!(code_at(&secret, 1111111109).unwrap(), "081804");
        assert_eq!(code_at(&secret, 1234567890).unwrap(), "005924");
    }

    #[test]
    fn verify_accepts_adjacent_steps_only() {
        let secret = generate_secret();
        let code = code_at(&secret, 1_000_000).unwrap();
        assert!(verify(&secret, &code, 1_000_000));
        assert!(verify(&secret, &code, 1_000_020));
        assert!(!verify(&secret, &code, 1_000_120));
        assert!(!verify(&secret, "000000", 1_000_000));
    }

    #[test]
    fn uri_encodes_issuer_and_account() {
        let uri = otpauth_uri("cf-secretemailalias", "me@example.com", "ABCDEF");
        assert!(
            uri.starts_with("otpauth://totp/cf-secretemailalias:me%40example.com?secret=ABCDEF")
        );
        assert!(uri.contains("issuer=cf-secretemailalias"));
    }
}
