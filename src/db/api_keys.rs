use super::{first_count, ts};
use alias_core::models::{ApiKey, User};
use alias_core::util::{new_id, now_secs};
use worker::d1::D1Database;
use worker::Result;

pub async fn create_api_key(
    db: &D1Database,
    user_id: &str,
    name: Option<&str>,
    token_hash: &str,
    token_prefix: &str,
    expires_at: Option<i64>,
) -> Result<ApiKey> {
    let id = new_id();
    let now = now_secs();
    worker::query!(
        db,
        "INSERT INTO api_keys (id, user_id, name, token_hash, token_prefix, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        &id,
        &user_id,
        &name,
        &token_hash,
        &token_prefix,
        &ts(now),
        &super::opt_ts(expires_at)
    )?
    .run()
    .await?;
    Ok(ApiKey {
        id,
        user_id: user_id.to_string(),
        name: name.map(|s| s.to_string()),
        token_hash: token_hash.to_string(),
        token_prefix: Some(token_prefix.to_string()),
        created_at: now,
        last_used_at: None,
        expires_at,
        revoked_at: None,
    })
}

pub async fn find_active_key_with_user(
    db: &D1Database,
    token_hash: &str,
    now: i64,
) -> Result<Option<(ApiKey, User)>> {
    let key = worker::query!(
        db,
        "SELECT * FROM api_keys WHERE token_hash = ?1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)",
        &token_hash,
        &ts(now)
    )?
    .first::<ApiKey>(None)
    .await?;
    let Some(key) = key else {
        return Ok(None);
    };
    let user = super::users::find_user_by_id(db, &key.user_id).await?;
    Ok(user.map(|u| (key, u)))
}

pub async fn touch_api_key(db: &D1Database, id: &str, now: i64) -> Result<()> {
    worker::query!(
        db,
        "UPDATE api_keys SET last_used_at = ?2 WHERE id = ?1",
        &id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn list_api_keys(db: &D1Database, user_id: &str) -> Result<Vec<ApiKey>> {
    let res = worker::query!(
        db,
        "SELECT * FROM api_keys WHERE user_id = ?1 ORDER BY created_at DESC",
        &user_id
    )?
    .all()
    .await?;
    res.results::<ApiKey>()
}

pub async fn revoke_api_key(db: &D1Database, user_id: &str, key_id: &str) -> Result<bool> {
    let res = worker::query!(
        db,
        "UPDATE api_keys SET revoked_at = ?3 WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
        &key_id,
        &user_id,
        &ts(now_secs())
    )?
    .run()
    .await?;
    Ok(res
        .meta()?
        .map(|m| m.changes.unwrap_or(0) > 0)
        .unwrap_or(true))
}

pub async fn revoke_by_hash(db: &D1Database, token_hash: &str) -> Result<()> {
    worker::query!(
        db,
        "UPDATE api_keys SET revoked_at = ?2 WHERE token_hash = ?1 AND revoked_at IS NULL",
        &token_hash,
        &ts(now_secs())
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn count_keys(db: &D1Database, user_id: &str) -> Result<i64> {
    first_count(
        worker::query!(
            db,
            "SELECT COUNT(*) AS c FROM api_keys WHERE user_id = ?1 AND revoked_at IS NULL",
            &user_id
        )?,
        "c",
    )
    .await
}
