use super::ts;
use alias_core::email_rules::matches_block_rule;
use alias_core::models::BlockRule;
use alias_core::util::{new_id, now_secs};
use worker::d1::D1Database;
use worker::Result;

pub async fn list_rules(
    db: &D1Database,
    user_id: &str,
    search: Option<&str>,
    rule_type: Option<&str>,
    limit: i32,
    offset: i32,
) -> Result<Vec<BlockRule>> {
    let search = search.unwrap_or("").to_string();
    let rule_type = rule_type.unwrap_or("").to_string();
    let res = worker::query!(
        db,
        "SELECT * FROM blocklist WHERE user_id = ?1 AND (?2 = '' OR rule_type = ?2) AND (?3 = '' OR value LIKE '%' || ?3 || '%') ORDER BY created_at DESC LIMIT ?4 OFFSET ?5",
        &user_id,
        &rule_type,
        &search,
        &limit,
        &offset
    )?
    .all()
    .await?;
    res.results::<BlockRule>()
}

pub async fn list_all_for_user(db: &D1Database, user_id: &str) -> Result<Vec<BlockRule>> {
    let res = worker::query!(
        db,
        "SELECT * FROM blocklist WHERE user_id = ?1 ORDER BY created_at DESC",
        &user_id
    )?
    .all()
    .await?;
    res.results::<BlockRule>()
}

pub async fn create_rule(
    db: &D1Database,
    user_id: &str,
    rule_type: &str,
    value: &str,
) -> Result<BlockRule> {
    if let Some(existing) = find_rule(db, user_id, rule_type, value).await? {
        return Ok(existing);
    }
    let id = new_id();
    let now = now_secs();
    let value = value.trim().to_ascii_lowercase();
    worker::query!(
        db,
        "INSERT INTO blocklist (id, user_id, rule_type, value, blocked, created_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)",
        &id,
        &user_id,
        &rule_type,
        &value,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(BlockRule {
        id,
        user_id: user_id.to_string(),
        rule_type: rule_type.to_string(),
        value,
        blocked: false,
        last_blocked_at: None,
        created_at: now,
    })
}

pub async fn find_rule(
    db: &D1Database,
    user_id: &str,
    rule_type: &str,
    value: &str,
) -> Result<Option<BlockRule>> {
    worker::query!(
        db,
        "SELECT * FROM blocklist WHERE user_id = ?1 AND rule_type = ?2 AND value = ?3",
        &user_id,
        &rule_type,
        &value.trim().to_ascii_lowercase()
    )?
    .first::<BlockRule>(None)
    .await
}

pub async fn delete_rule(db: &D1Database, user_id: &str, id: &str) -> Result<bool> {
    let existing = worker::query!(
        db,
        "SELECT * FROM blocklist WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .first::<BlockRule>(None)
    .await?;
    if existing.is_none() {
        return Ok(false);
    }
    worker::query!(
        db,
        "DELETE FROM blocklist WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .run()
    .await?;
    Ok(true)
}

pub async fn find_matching_rule(
    db: &D1Database,
    user_id: &str,
    sender_email: &str,
) -> Result<Option<BlockRule>> {
    let rules = list_all_for_user(db, user_id).await?;
    Ok(rules
        .into_iter()
        .find(|r| matches_block_rule(sender_email, &r.rule_type, &r.value)))
}

pub async fn mark_blocked(db: &D1Database, id: &str, now: i64) -> Result<()> {
    worker::query!(
        db,
        "UPDATE blocklist SET blocked = blocked + 1, last_blocked_at = ?2 WHERE id = ?1",
        &id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}
