//! Opt-in mail archive: raw messages live in R2 (`MAIL_R2` binding), metadata in D1.
//!
//! Archiving is strictly best-effort: failures are logged and never fail mail delivery.

use crate::config::App;
use crate::db;
use alias_core::models::{ArchivedMessage, UserSettings};
use alias_core::util::{new_id, now_secs};
use worker::{console_log, Result};

pub struct ArchivePayload<'a> {
    pub user_id: &'a str,
    pub alias_id: Option<&'a str>,
    pub alias_email: &'a str,
    pub direction: &'a str,
    pub action: &'a str,
    pub sender: &'a str,
    pub recipient: &'a str,
    pub subject: Option<&'a str>,
    pub message_id: Option<&'a str>,
    pub raw: &'a [u8],
    pub has_attachments: bool,
}

pub fn retention_seconds(settings: &UserSettings) -> Option<i64> {
    let days = settings.archive_retention_days.clamp(1, 3650);
    Some(days * 86400)
}

pub async fn maybe_archive(app: &App, settings: &UserSettings, payload: ArchivePayload<'_>) {
    if !settings.archive_enabled {
        return;
    }
    if let Err(err) = archive_message(app, settings, payload).await {
        console_log!("archive failed (mail flow unaffected): {}", err);
    }
}

async fn archive_message(app: &App, settings: &UserSettings, p: ArchivePayload<'_>) -> Result<()> {
    let bucket = match app.env.bucket("MAIL_R2") {
        Ok(b) => b,
        Err(_) => {
            console_log!("archive skipped: MAIL_R2 binding is not configured");
            return Ok(());
        }
    };
    let db = app.env.d1("DB")?;
    let id = new_id();
    let now = now_secs();
    let r2_key = format!("archive/{}/{}.eml", p.user_id, id);
    let expires_at = retention_seconds(settings).map(|s| now + s);
    bucket
        .put(r2_key.clone(), p.raw.to_vec())
        .http_metadata(worker::HttpMetadata {
            content_type: Some("message/rfc822".to_string()),
            content_language: None,
            content_disposition: None,
            content_encoding: None,
            cache_control: None,
            cache_expiry: None,
        })
        .execute()
        .await
        .map_err(|e| worker::Error::RustError(format!("R2 put: {}", e)))?;
    let msg = ArchivedMessage {
        id: id.clone(),
        user_id: p.user_id.to_string(),
        alias_id: p.alias_id.map(str::to_string),
        alias_email: Some(p.alias_email.to_string()),
        direction: p.direction.to_string(),
        action: p.action.to_string(),
        sender: Some(p.sender.to_string()),
        recipient: Some(p.recipient.to_string()),
        subject: p.subject.map(str::to_string),
        message_id: p.message_id.map(str::to_string),
        r2_key,
        size: p.raw.len() as i64,
        has_attachments: p.has_attachments,
        created_at: now,
        expires_at,
    };
    if let Err(err) = db::archive::insert_archived(&db, &msg).await {
        let _ = bucket.delete(&msg.r2_key).await;
        return Err(err);
    }
    Ok(())
}

pub async fn load_raw(app: &App, message: &ArchivedMessage) -> Option<Vec<u8>> {
    let bucket = app.env.bucket("MAIL_R2").ok()?;
    let obj = bucket.get(message.r2_key.clone()).execute().await.ok()??;
    let body = obj.body()?;
    body.bytes().await.ok()
}

pub async fn delete_keys(app: &App, keys: &[String]) {
    let Ok(bucket) = app.env.bucket("MAIL_R2") else {
        return;
    };
    for key in keys {
        if let Err(err) = bucket.delete(key.clone()).await {
            console_log!("R2 delete {} failed: {}", key, err);
        }
    }
}

/// Scheduled cleanup: expired archived mail, R2 objects, sessions and stale dedupe rows.
pub async fn cleanup(app: &App) -> Result<()> {
    let db = db::db(app).map_err(|e| worker::Error::RustError(e.message))?;
    let now = now_secs();
    let expired = db::archive::expired_messages(&db, now, 200).await?;
    if !expired.is_empty() {
        let keys: Vec<String> = expired.iter().map(|m| m.r2_key.clone()).collect();
        delete_keys(app, &keys).await;
        for m in &expired {
            db::archive::delete_expired_by_id(&db, &m.id).await?;
        }
        console_log!("archive cleanup: purged {} message(s)", expired.len());
    }
    let _ = db::sessions::cleanup_expired(&db).await;
    let _ = db::dedupe::prune(&db, now - 14 * 86400).await;
    let _ = db::ratelimit::prune(&db, now - 2 * 86400).await;
    let _ = db::passkeys::cleanup_challenges(&db, now).await;
    let _ = db::passkeys::cleanup_password_resets(&db, now).await;
    let _ = db::passkeys::cleanup_email_verifications(&db, now).await;
    Ok(())
}
