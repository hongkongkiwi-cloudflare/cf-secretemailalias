use super::ts;
use alias_core::models::ArchivedMessage;
use worker::d1::D1Database;
use worker::Result;

pub async fn insert_archived(db: &D1Database, m: &ArchivedMessage) -> Result<()> {
    worker::query!(
        db,
        "INSERT INTO archived_messages (id, user_id, alias_id, alias_email, direction, action, sender, recipient, subject, message_id, r2_key, size, has_attachments, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        &m.id,
        &m.user_id,
        &m.alias_id,
        &m.alias_email,
        &m.direction,
        &m.action,
        &m.sender,
        &m.recipient,
        &m.subject,
        &m.message_id,
        &m.r2_key,
        &(m.size as f64),
        &super::flag(m.has_attachments),
        &ts(m.created_at),
        &super::opt_ts(m.expires_at)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn list_archived(
    db: &D1Database,
    user_id: &str,
    limit: i32,
    offset: i32,
) -> Result<Vec<ArchivedMessage>> {
    let res = worker::query!(
        db,
        "SELECT * FROM archived_messages WHERE user_id = ?1 ORDER BY created_at DESC, id DESC LIMIT ?2 OFFSET ?3",
        &user_id,
        &limit,
        &offset
    )?
    .all()
    .await?;
    res.results::<ArchivedMessage>()
}

pub async fn get_archived_for_user(
    db: &D1Database,
    user_id: &str,
    id: &str,
) -> Result<Option<ArchivedMessage>> {
    worker::query!(
        db,
        "SELECT * FROM archived_messages WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .first::<ArchivedMessage>(None)
    .await
}

pub async fn delete_archived(db: &D1Database, user_id: &str, id: &str) -> Result<bool> {
    if get_archived_for_user(db, user_id, id).await?.is_none() {
        return Ok(false);
    }
    worker::query!(
        db,
        "DELETE FROM archived_messages WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .run()
    .await?;
    Ok(true)
}

pub async fn delete_all_for_user(db: &D1Database, user_id: &str) -> Result<Vec<String>> {
    let rows = worker::query!(
        db,
        "SELECT r2_key AS r2_key FROM archived_messages WHERE user_id = ?1",
        &user_id
    )?
    .all()
    .await?;
    let keys: Vec<String> = rows
        .results::<serde_json::Value>()?
        .into_iter()
        .filter_map(|v| v.get("r2_key").and_then(|k| k.as_str()).map(str::to_string))
        .collect();
    worker::query!(
        db,
        "DELETE FROM archived_messages WHERE user_id = ?1",
        &user_id
    )?
    .run()
    .await?;
    Ok(keys)
}

pub async fn expired_messages(
    db: &D1Database,
    now: i64,
    limit: i32,
) -> Result<Vec<ArchivedMessage>> {
    let res = worker::query!(
        db,
        "SELECT * FROM archived_messages WHERE expires_at IS NOT NULL AND expires_at <= ?1 ORDER BY expires_at ASC LIMIT ?2",
        &ts(now),
        &limit
    )?
    .all()
    .await?;
    res.results::<ArchivedMessage>()
}

pub async fn delete_expired_by_id(db: &D1Database, id: &str) -> Result<()> {
    worker::query!(db, "DELETE FROM archived_messages WHERE id = ?1", &id)?
        .run()
        .await?;
    Ok(())
}

pub async fn stats_for_user(db: &D1Database, user_id: &str) -> Result<(i64, i64)> {
    let row = worker::query!(
        db,
        "SELECT COUNT(*) AS c, COALESCE(SUM(size), 0) AS total FROM archived_messages WHERE user_id = ?1",
        &user_id
    )?
    .first::<serde_json::Value>(None)
    .await?;
    let get = |key: &str| -> i64 {
        row.as_ref()
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
            .unwrap_or(0)
    };
    Ok((get("c"), get("total")))
}

pub async fn list_archived_filtered(
    db: &D1Database,
    user_id: &str,
    search: &str,
    limit: i32,
    offset: i32,
) -> Result<Vec<ArchivedMessage>> {
    let term = search.trim().to_string();
    let res = worker::query!(
        db,
        "SELECT * FROM archived_messages WHERE user_id = ?1 AND (?2 = '' OR COALESCE(subject,'') LIKE '%' || ?2 || '%' OR COALESCE(sender,'') LIKE '%' || ?2 || '%' OR COALESCE(recipient,'') LIKE '%' || ?2 || '%' OR COALESCE(alias_email,'') LIKE '%' || ?2 || '%') ORDER BY created_at DESC, id DESC LIMIT ?3 OFFSET ?4",
        &user_id,
        &term,
        &limit,
        &offset
    )?
    .all()
    .await?;
    res.results::<ArchivedMessage>()
}
