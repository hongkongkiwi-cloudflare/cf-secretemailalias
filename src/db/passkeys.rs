use super::ts;
use alias_core::models::Passkey;
use alias_core::util::{new_id, now_secs};
use worker::d1::D1Database;
use worker::Result;

#[allow(clippy::too_many_arguments)]
pub async fn create_passkey(
    db: &D1Database,
    user_id: &str,
    credential_id: &str,
    name: Option<&str>,
    alg: i64,
    public_key: &str,
    sign_count: u32,
    aaguid: Option<&str>,
    transports: Option<&str>,
    backed_up: bool,
) -> Result<Passkey> {
    let id = new_id();
    let now = now_secs();
    worker::query!(
        db,
        "INSERT INTO passkeys (id, user_id, credential_id, name, alg, public_key, sign_count, aaguid, transports, backed_up, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        &id,
        &user_id,
        &credential_id,
        &name,
        &alg,
        &public_key,
        &(sign_count as f64),
        &aaguid,
        &transports,
        &super::flag(backed_up),
        &ts(now)
    )?
    .run()
    .await?;
    Ok(Passkey {
        id,
        user_id: user_id.to_string(),
        credential_id: credential_id.to_string(),
        name: name.map(str::to_string),
        alg,
        public_key: public_key.to_string(),
        sign_count: sign_count as i64,
        aaguid: aaguid.map(str::to_string),
        transports: transports.map(str::to_string),
        backed_up,
        created_at: now,
        last_used_at: None,
    })
}

pub async fn list_passkeys(db: &D1Database, user_id: &str) -> Result<Vec<Passkey>> {
    let res = worker::query!(
        db,
        "SELECT * FROM passkeys WHERE user_id = ?1 ORDER BY created_at DESC",
        &user_id
    )?
    .all()
    .await?;
    res.results::<Passkey>()
}

pub async fn get_passkey_by_credential(
    db: &D1Database,
    credential_id: &str,
) -> Result<Option<Passkey>> {
    worker::query!(
        db,
        "SELECT * FROM passkeys WHERE credential_id = ?1",
        &credential_id
    )?
    .first::<Passkey>(None)
    .await
}

pub async fn delete_passkey(db: &D1Database, user_id: &str, id: &str) -> Result<bool> {
    let existing = worker::query!(
        db,
        "SELECT id FROM passkeys WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .first::<serde_json::Value>(None)
    .await?;
    if existing.is_none() {
        return Ok(false);
    }
    worker::query!(
        db,
        "DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .run()
    .await?;
    Ok(true)
}

pub async fn update_passkey_use(
    db: &D1Database,
    credential_id: &str,
    sign_count: u32,
    backed_up: bool,
    now: i64,
) -> Result<()> {
    worker::query!(
        db,
        "UPDATE passkeys SET sign_count = ?2, backed_up = ?3, last_used_at = ?4 WHERE credential_id = ?1",
        &credential_id,
        &(sign_count as f64),
        &super::flag(backed_up),
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn create_challenge(
    db: &D1Database,
    user_id: Option<&str>,
    kind: &str,
    challenge: &str,
    expires_at: i64,
) -> Result<()> {
    let id = new_id();
    let now = now_secs();
    worker::query!(
        db,
        "INSERT INTO webauthn_challenges (id, user_id, kind, challenge, expires_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        &id,
        &user_id,
        &kind,
        &challenge,
        &ts(expires_at),
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

/// Atomically consumes a stored challenge (single use). Returns false when missing/expired.
pub async fn take_challenge(
    db: &D1Database,
    user_id: Option<&str>,
    kind: &str,
    challenge: &str,
    now: i64,
) -> Result<bool> {
    let row = worker::query!(
        db,
        "SELECT id FROM webauthn_challenges WHERE challenge = ?1 AND kind = ?2 AND ((?3 IS NULL AND user_id IS NULL) OR user_id = ?3) AND expires_at > ?4 ORDER BY created_at DESC LIMIT 1",
        &challenge,
        &kind,
        &user_id,
        &ts(now)
    )?
    .first::<serde_json::Value>(None)
    .await?;
    let Some(value) = row else {
        return Ok(false);
    };
    let Some(id) = value.get("id").and_then(|v| v.as_str()) else {
        return Ok(false);
    };
    worker::query!(db, "DELETE FROM webauthn_challenges WHERE id = ?1", &id)?
        .run()
        .await?;
    Ok(true)
}

pub async fn cleanup_challenges(db: &D1Database, now: i64) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM webauthn_challenges WHERE expires_at <= ?1",
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn create_password_reset(
    db: &D1Database,
    user_id: &str,
    token_hash: &str,
    expires_at: i64,
) -> Result<()> {
    let id = new_id();
    let now = now_secs();
    worker::query!(
        db,
        "INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        &id,
        &user_id,
        &token_hash,
        &ts(expires_at),
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

/// Consumes a password reset token. Returns the user id when valid + unused.
pub async fn consume_password_reset(
    db: &D1Database,
    token_hash: &str,
    now: i64,
) -> Result<Option<String>> {
    let row = worker::query!(
        db,
        "SELECT id, user_id FROM password_resets WHERE token_hash = ?1 AND used_at IS NULL AND expires_at > ?2 ORDER BY created_at DESC LIMIT 1",
        &token_hash,
        &ts(now)
    )?
    .first::<serde_json::Value>(None)
    .await?;
    let Some(value) = row else {
        return Ok(None);
    };
    let Some(id) = value.get("id").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let Some(user_id) = value.get("user_id").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    worker::query!(
        db,
        "UPDATE password_resets SET used_at = ?2 WHERE id = ?1",
        &id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(Some(user_id.to_string()))
}

pub async fn cleanup_password_resets(db: &D1Database, now: i64) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM password_resets WHERE expires_at <= ?1 OR used_at IS NOT NULL",
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn create_email_verification(
    db: &D1Database,
    user_id: &str,
    token_hash: &str,
    expires_at: i64,
) -> Result<()> {
    let id = new_id();
    let now = now_secs();
    worker::query!(
        db,
        "INSERT INTO email_verifications (id, user_id, token_hash, expires_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        &id,
        &user_id,
        &token_hash,
        &ts(expires_at),
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn consume_email_verification(
    db: &D1Database,
    token_hash: &str,
    now: i64,
) -> Result<Option<String>> {
    let row = worker::query!(
        db,
        "SELECT id, user_id FROM email_verifications WHERE token_hash = ?1 AND used_at IS NULL AND expires_at > ?2 ORDER BY created_at DESC LIMIT 1",
        &token_hash,
        &ts(now)
    )?
    .first::<serde_json::Value>(None)
    .await?;
    let Some(value) = row else {
        return Ok(None);
    };
    let Some(id) = value.get("id").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let Some(user_id) = value.get("user_id").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    worker::query!(
        db,
        "UPDATE email_verifications SET used_at = ?2 WHERE id = ?1",
        &id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(Some(user_id.to_string()))
}

pub async fn cleanup_email_verifications(db: &D1Database, now: i64) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM email_verifications WHERE expires_at <= ?1 OR used_at IS NOT NULL",
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}
