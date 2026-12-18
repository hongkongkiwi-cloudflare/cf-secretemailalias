use crate::config::{App, PasswordHasherKind};
use crate::error::{ApiError, ApiResult};
use alias_core::util::{hash_api_key, random_alphanumeric, random_bytes, random_urlsafe_token};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use worker::Headers;

pub fn generate_api_key() -> (String, String, String) {
    let raw = format!("addy_io_{}", random_alphanumeric(40));
    let hash = hash_api_key(&raw);
    let prefix: String = raw.chars().take(12).collect();
    (raw, hash, prefix)
}

pub fn extraction_from_headers(headers: &Headers) -> Option<String> {
    if let Ok(Some(v)) = headers.get("authentication") {
        let v = v.trim().to_string();
        if !v.is_empty() {
            return Some(v.strip_prefix("ApiKey ").unwrap_or(&v).to_string());
        }
    }
    if let Ok(Some(v)) = headers.get("authorization") {
        let v = v.trim();
        if let Some(rest) = v
            .strip_prefix("Bearer ")
            .or_else(|| v.strip_prefix("bearer "))
        {
            let rest = rest.trim();
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

pub async fn authenticate_api_user(
    app: &App,
    headers: &Headers,
) -> ApiResult<(alias_core::models::ApiKey, alias_core::models::User)> {
    let token = extraction_from_headers(headers)
        .ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
    let hash = hash_api_key(&token);
    let now = alias_core::util::now_secs();
    let db = app.env.d1("DB").map_err(ApiError::from)?;
    let found = crate::db::api_keys::find_active_key_with_user(&db, &hash, now).await?;
    let (key, user) = found.ok_or_else(|| ApiError::unauthorized("Invalid API key"))?;
    // Touch last_used_at at most every 5 minutes to avoid a D1 write on every request.
    if key.last_used_at.unwrap_or(0) < now - 300 {
        let _ = crate::db::api_keys::touch_api_key(&db, &key.id, now).await;
    }
    Ok((key, user))
}

pub fn new_session_token() -> (String, String, String) {
    let token = random_urlsafe_token(32);
    let hash = alias_core::util::sha256_hex(token.as_bytes());
    let csrf = random_urlsafe_token(24);
    (token, hash, csrf)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hash_password(plain: &str, kind: PasswordHasherKind) -> Result<(String, String), String> {
    match kind {
        PasswordHasherKind::Argon2id => hash_argon2id(plain),
        PasswordHasherKind::Pbkdf2 => hash_pbkdf2(plain),
    }
}

fn hash_argon2id(plain: &str) -> Result<(String, String), String> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::Argon2;
    let salt_bytes = random_bytes(16);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| e.to_string())?;
    let hash = Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string();
    Ok((hash, "argon2id".to_string()))
}

fn hash_pbkdf2(plain: &str) -> Result<(String, String), String> {
    use sha2::Sha256;
    let salt = random_bytes(16);
    let rounds: u32 = 100_000;
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(plain.as_bytes(), &salt, rounds, &mut out);
    let encoded = format!(
        "pbkdf2-sha256${}${}${}",
        rounds,
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(out)
    );
    Ok((encoded, "pbkdf2".to_string()))
}

pub fn verify_password(stored: &str, plain: &str) -> bool {
    if stored.starts_with("$argon2") {
        use argon2::password_hash::{PasswordHash, PasswordVerifier};
        use argon2::Argon2;
        let Ok(parsed) = PasswordHash::new(stored) else {
            return false;
        };
        return Argon2::default()
            .verify_password(plain.as_bytes(), &parsed)
            .is_ok();
    }
    if let Some(rest) = stored.strip_prefix("pbkdf2-sha256$") {
        let mut parts = rest.split('$');
        let Some(rounds_raw) = parts.next() else {
            return false;
        };
        let Some(salt_b64) = parts.next() else {
            return false;
        };
        let Some(hash_b64) = parts.next() else {
            return false;
        };
        let Ok(rounds) = rounds_raw.parse::<u32>() else {
            return false;
        };
        let Ok(salt) = URL_SAFE_NO_PAD.decode(salt_b64) else {
            return false;
        };
        let Ok(expected) = URL_SAFE_NO_PAD.decode(hash_b64) else {
            return false;
        };
        let mut actual = vec![0u8; expected.len()];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(plain.as_bytes(), &salt, rounds, &mut actual);
        return ct_eq(&actual, &expected);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_keys_shape_valid_for_addy() {
        let (raw, hash, prefix) = generate_api_key();
        assert!(raw.starts_with("addy_io_"));
        assert_eq!(raw.len(), 48);
        assert_eq!(hash.len(), 64);
        assert_eq!(prefix.len(), 12);
        assert_eq!(hash, hash_api_key(&raw));
    }

    #[test]
    fn pbkdf2_roundtrip() {
        let (stored, algo) = hash_pbkdf2("hunter2").unwrap();
        assert_eq!(algo, "pbkdf2");
        assert!(verify_password(&stored, "hunter2"));
        assert!(!verify_password(&stored, "hunter3"));
    }
}
