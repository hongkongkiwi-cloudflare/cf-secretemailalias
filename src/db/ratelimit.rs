use super::ts;
use worker::d1::D1Database;
use worker::Result;

fn count_from_value(v: Option<serde_json::Value>) -> i64 {
    v.and_then(|row| row.get("count").cloned())
        .and_then(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)))
        .unwrap_or(0)
}

fn window_from_value(v: Option<serde_json::Value>) -> i64 {
    v.and_then(|row| row.get("window_start").cloned())
        .and_then(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)))
        .unwrap_or(0)
}

/// Returns how many hits were recorded in the current window.
pub async fn peek(db: &D1Database, key: &str, now: i64, window_secs: i64) -> Result<i64> {
    let row = worker::query!(
        db,
        "SELECT window_start AS window_start, count AS count FROM rate_limits WHERE key = ?1",
        &key
    )?
    .first::<serde_json::Value>(None)
    .await?;
    if row.is_none() {
        return Ok(0);
    }
    let start = window_from_value(row.clone());
    if now - start >= window_secs {
        return Ok(0);
    }
    Ok(count_from_value(row))
}

/// Increments the counter and returns the new count within the sliding fixed window.
pub async fn hit(db: &D1Database, key: &str, now: i64, window_secs: i64) -> Result<i64> {
    let row = worker::query!(
        db,
        "SELECT window_start AS window_start, count AS count FROM rate_limits WHERE key = ?1",
        &key
    )?
    .first::<serde_json::Value>(None)
    .await?;
    if let Some(existing) = &row {
        let start = window_from_value(Some(existing.clone()));
        if now - start < window_secs {
            let next = count_from_value(Some(existing.clone())) + 1;
            worker::query!(
                db,
                "UPDATE rate_limits SET count = ?2, updated_at = ?3 WHERE key = ?1",
                &key,
                &(next as f64),
                &ts(now)
            )?
            .run()
            .await?;
            return Ok(next);
        }
    }
    worker::query!(
        db,
        "INSERT INTO rate_limits (key, window_start, count, updated_at) VALUES (?1, ?2, 1, ?2) ON CONFLICT(key) DO UPDATE SET window_start = excluded.window_start, count = 1, updated_at = excluded.updated_at",
        &key,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(1)
}

pub async fn reset(db: &D1Database, key: &str) -> Result<()> {
    worker::query!(db, "DELETE FROM rate_limits WHERE key = ?1", &key)?
        .run()
        .await?;
    Ok(())
}

/// Checks and consumes one unit; returns true when the request is over the limit.
pub async fn enforce(
    db: &D1Database,
    key: &str,
    limit: i64,
    window_secs: i64,
    now: i64,
) -> Result<bool> {
    let count = hit(db, key, now, window_secs).await?;
    Ok(count > limit)
}

pub async fn prune(db: &D1Database, older_than: i64) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM rate_limits WHERE updated_at < ?1",
        &ts(older_than)
    )?
    .run()
    .await?;
    Ok(())
}
