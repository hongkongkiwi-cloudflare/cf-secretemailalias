use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuffixClaims {
    pub domain_id: String,
    pub exp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuffixError {
    Malformed,
    InvalidSignature,
    Expired,
}

fn mac(secret: &str, payload: &str) -> Vec<u8> {
    let mut h = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac accepts any key length");
    h.update(payload.as_bytes());
    h.finalize().into_bytes().to_vec()
}

pub fn sign_suffix(secret: &str, user_id: &str, domain_id: &str, exp: i64) -> String {
    let payload = format!("sl-suffix|{}|{}|{}", user_id, domain_id, exp);
    let sig = URL_SAFE_NO_PAD.encode(mac(secret, &payload));
    format!("v1.{}.{}.{}", domain_id, exp, sig)
}

pub fn verify_suffix(
    secret: &str,
    user_id: &str,
    token: &str,
    now: i64,
) -> Result<SuffixClaims, SuffixError> {
    let mut parts = token.split('.');
    let version = parts.next().ok_or(SuffixError::Malformed)?;
    let domain_id = parts.next().ok_or(SuffixError::Malformed)?;
    let exp_raw = parts.next().ok_or(SuffixError::Malformed)?;
    let sig = parts.next().ok_or(SuffixError::Malformed)?;
    if version != "v1" || parts.next().is_some() || domain_id.is_empty() {
        return Err(SuffixError::Malformed);
    }
    let exp: i64 = exp_raw.parse().map_err(|_| SuffixError::Malformed)?;
    let payload = format!("sl-suffix|{}|{}|{}", user_id, domain_id, exp);
    let expected = mac(secret, &payload);
    let raw_sig = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|_| SuffixError::Malformed)?;
    let mut verifier = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    verifier.update(payload.as_bytes());
    verifier
        .verify_slice(&raw_sig)
        .map_err(|_| SuffixError::InvalidSignature)?;
    let _ = expected;
    if exp < now {
        return Err(SuffixError::Expired);
    }
    Ok(SuffixClaims {
        domain_id: domain_id.to_string(),
        exp,
    })
}

pub fn sign_mfa(secret: &str, user_id: &str, exp: i64) -> String {
    let payload = format!("sl-mfa|{}|{}", user_id, exp);
    let sig = URL_SAFE_NO_PAD.encode(mac(secret, &payload));
    format!("m1.{}.{}.{}", user_id, exp, sig)
}

pub fn verify_mfa(secret: &str, token: &str, now: i64) -> Result<String, SuffixError> {
    let mut parts = token.split('.');
    let version = parts.next().ok_or(SuffixError::Malformed)?;
    let user_id = parts.next().ok_or(SuffixError::Malformed)?;
    let exp_raw = parts.next().ok_or(SuffixError::Malformed)?;
    let sig = parts.next().ok_or(SuffixError::Malformed)?;
    if version != "m1" || parts.next().is_some() || user_id.is_empty() {
        return Err(SuffixError::Malformed);
    }
    let exp: i64 = exp_raw.parse().map_err(|_| SuffixError::Malformed)?;
    let payload = format!("sl-mfa|{}|{}", user_id, exp);
    let raw_sig = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|_| SuffixError::Malformed)?;
    let mut verifier = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    verifier.update(payload.as_bytes());
    verifier
        .verify_slice(&raw_sig)
        .map_err(|_| SuffixError::InvalidSignature)?;
    if exp < now {
        return Err(SuffixError::Expired);
    }
    Ok(user_id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mfa_token_roundtrip_and_expiry() {
        let token = sign_mfa("secret", "user-1", 2000);
        assert_eq!(verify_mfa("secret", &token, 1000).unwrap(), "user-1");
        assert_eq!(
            verify_mfa("secret", &token, 3000),
            Err(SuffixError::Expired)
        );
        assert_eq!(
            verify_mfa("other", &token, 1000),
            Err(SuffixError::InvalidSignature)
        );
    }

    #[test]
    fn signs_and_verifies() {
        let token = sign_suffix("secret", "user-1", "dom-1", 2000);
        let claims = verify_suffix("secret", "user-1", &token, 1000).unwrap();
        assert_eq!(claims.domain_id, "dom-1");
        assert_eq!(claims.exp, 2000);
    }

    #[test]
    fn rejects_tamper_expiry_and_other_user() {
        let token = sign_suffix("secret", "user-1", "dom-1", 2000);
        assert_eq!(
            verify_suffix("secret", "user-2", &token, 1000),
            Err(SuffixError::InvalidSignature)
        );
        assert_eq!(
            verify_suffix("secret", "user-1", &token, 3000),
            Err(SuffixError::Expired)
        );
        assert_eq!(
            verify_suffix("other", "user-1", &token, 1000),
            Err(SuffixError::InvalidSignature)
        );
        assert_eq!(
            verify_suffix("secret", "user-1", "v1.dom.2000.bad", 1000),
            Err(SuffixError::Malformed)
        );
    }
}
