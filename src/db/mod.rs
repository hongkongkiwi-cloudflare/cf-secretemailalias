#![allow(dead_code)]

use serde_json::Value;
use worker::d1::{D1Database, D1PreparedStatement};
use worker::Result;

pub mod activities;
pub mod aliases;
pub mod api_keys;
pub mod archive;
pub mod blocklist;
pub mod contacts;
pub mod dedupe;
pub mod domains;
pub mod labels;
pub mod passkeys;
pub mod ratelimit;
pub mod recipients;
pub mod sessions;
pub mod users;

pub(crate) async fn num_id_for(db: &D1Database, table: &str, id: &str) -> Result<Option<i64>> {
    let sql = format!("SELECT num_id FROM {} WHERE id = ?1", table);
    let row = worker::query!(db, sql.as_str(), &id)?
        .first::<Value>(None)
        .await?;
    Ok(row.and_then(|v| {
        v.get("num_id")
            .and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f as i64)))
    }))
}

pub(crate) fn ts(v: i64) -> f64 {
    v as f64
}

pub(crate) fn opt_ts(v: Option<i64>) -> Option<f64> {
    v.map(ts)
}

pub(crate) fn flag(v: bool) -> i32 {
    if v {
        1
    } else {
        0
    }
}

pub(crate) fn de_flag(v: Option<Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(s)) => s == "1" || s == "true",
        _ => false,
    }
}

pub(crate) async fn first_count(stmt: D1PreparedStatement, key: &str) -> Result<i64> {
    let row = stmt.first::<Value>(None).await?;
    Ok(row
        .and_then(|obj| obj.get(key).cloned())
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
        .unwrap_or(0))
}

pub fn db(app: &crate::config::App) -> std::result::Result<D1Database, crate::error::ApiError> {
    app.env.d1("DB").map_err(crate::error::ApiError::from)
}
