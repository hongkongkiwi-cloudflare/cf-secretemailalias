use super::ts;
use alias_core::models::WebSession;
use alias_core::util::{new_id, now_secs};
use worker::d1::D1Database;
use worker::Result;

pub async fn create_session(
    db: &D1Database,
    user_id: &str,
    token_hash: &str,
    csrf_token: &str,
    expires_at: i64,
) -> Result<WebSession> {
    let id = new_id();
    let now = now_secs();
    worker::query!(
        db,
        "INSERT INTO sessions (id, user_id, token_hash, csrf_token, expires_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        &id,
        &user_id,
        &token_hash,
        &csrf_token,
        &ts(expires_at),
        &ts(now)
    )?
    .run()
    .await?;
    Ok(WebSession {
        id,
        user_id: user_id.to_string(),
        token_hash: token_hash.to_string(),
        csrf_token: csrf_token.to_string(),
        expires_at,
        created_at: now,
    })
}

pub async fn find_session(
    db: &D1Database,
    token_hash: &str,
    now: i64,
) -> Result<Option<WebSession>> {
    worker::query!(
        db,
        "SELECT * FROM sessions WHERE token_hash = ?1 AND expires_at > ?2",
        &token_hash,
        &ts(now)
    )?
    .first::<WebSession>(None)
    .await
}

pub async fn delete_session(db: &D1Database, token_hash: &str) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM sessions WHERE token_hash = ?1",
        &token_hash
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn delete_user_sessions(db: &D1Database, user_id: &str) -> Result<()> {
    worker::query!(db, "DELETE FROM sessions WHERE user_id = ?1", &user_id)?
        .run()
        .await?;
    Ok(())
}

pub async fn cleanup_expired(db: &D1Database) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM sessions WHERE expires_at <= ?1",
        &ts(now_secs())
    )?
    .run()
    .await?;
    Ok(())
}
