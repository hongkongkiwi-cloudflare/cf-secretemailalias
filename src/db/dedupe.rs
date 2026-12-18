use super::ts;
use worker::d1::D1Database;
use worker::Result;

pub async fn is_processed(db: &D1Database, key: &str) -> Result<bool> {
    let row = worker::query!(
        db,
        "SELECT 1 AS x FROM inbound_dedupe WHERE dedupe_key = ?1",
        &key
    )?
    .first::<serde_json::Value>(None)
    .await?;
    Ok(row.is_some())
}

pub async fn mark_processed(db: &D1Database, key: &str, now: i64) -> Result<()> {
    worker::query!(
        db,
        "INSERT OR REPLACE INTO inbound_dedupe (dedupe_key, processed_at) VALUES (?1, ?2)",
        &key,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn prune(db: &D1Database, older_than: i64) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM inbound_dedupe WHERE processed_at < ?1",
        &ts(older_than)
    )?
    .run()
    .await?;
    Ok(())
}
