use super::{first_count, ts};
use alias_core::models::Activity;
use worker::d1::D1Database;
use worker::Result;

#[allow(clippy::too_many_arguments)]
pub async fn insert_activity(
    db: &D1Database,
    alias_id: Option<&str>,
    contact_id: Option<&str>,
    action: &str,
    sender: &str,
    recipient: &str,
    reverse_alias: Option<&str>,
    timestamp: i64,
) -> Result<()> {
    worker::query!(
        db,
        "INSERT INTO activities (alias_id, contact_id, action, sender, recipient, reverse_alias, timestamp) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        &alias_id,
        &contact_id,
        &action,
        &sender,
        &recipient,
        &reverse_alias,
        &ts(timestamp)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn list_activities(
    db: &D1Database,
    alias_id: &str,
    limit: i32,
    offset: i32,
) -> Result<Vec<Activity>> {
    let res = worker::query!(
        db,
        "SELECT * FROM activities WHERE alias_id = ?1 ORDER BY timestamp DESC, id DESC LIMIT ?2 OFFSET ?3",
        &alias_id,
        &limit,
        &offset
    )?
    .all()
    .await?;
    res.results::<Activity>()
}

pub async fn count_activities(db: &D1Database, alias_id: &str) -> Result<i64> {
    first_count(
        worker::query!(
            db,
            "SELECT COUNT(*) AS c FROM activities WHERE alias_id = ?1",
            &alias_id
        )?,
        "c",
    )
    .await
}

pub async fn list_recent_for_user(
    db: &D1Database,
    user_id: &str,
    limit: i32,
) -> Result<Vec<Activity>> {
    let res = worker::query!(
        db,
        "SELECT act.* FROM activities act JOIN aliases a ON a.id = act.alias_id WHERE a.user_id = ?1 ORDER BY act.timestamp DESC, act.id DESC LIMIT ?2",
        &user_id,
        &limit
    )?
    .all()
    .await?;
    res.results::<Activity>()
}
