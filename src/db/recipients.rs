use super::{first_count, flag, ts};
use alias_core::models::{Recipient, RecipientRef};
use alias_core::util::{new_id, now_secs};
use worker::d1::D1Database;
use worker::Result;

pub async fn list_recipients(
    db: &D1Database,
    user_id: &str,
    include_inactive: bool,
) -> Result<Vec<Recipient>> {
    let res = if include_inactive {
        worker::query!(
            db,
            "SELECT * FROM recipients WHERE user_id = ?1 ORDER BY is_default DESC, created_at ASC",
            &user_id
        )?
        .all()
        .await?
    } else {
        worker::query!(
            db,
            "SELECT * FROM recipients WHERE user_id = ?1 AND active = 1 ORDER BY is_default DESC, created_at ASC",
            &user_id
        )?
        .all()
        .await?
    };
    res.results::<Recipient>()
}

pub async fn get_recipient(db: &D1Database, user_id: &str, id: &str) -> Result<Option<Recipient>> {
    worker::query!(
        db,
        "SELECT * FROM recipients WHERE user_id = ?2 AND (id = ?1 OR CAST(num_id AS TEXT) = ?1)",
        &id,
        &user_id
    )?
    .first::<Recipient>(None)
    .await
}

pub async fn default_recipient(db: &D1Database, user_id: &str) -> Result<Option<Recipient>> {
    let preferred = worker::query!(
        db,
        "SELECT * FROM recipients WHERE user_id = ?1 AND active = 1 ORDER BY is_default DESC, created_at ASC LIMIT 1",
        &user_id
    )?
    .first::<Recipient>(None)
    .await?;
    Ok(preferred)
}

pub async fn create_recipient(
    db: &D1Database,
    user_id: &str,
    email: &str,
    make_default: bool,
    verified: bool,
) -> Result<Recipient> {
    let id = new_id();
    let now = now_secs();
    let email = email.trim().to_ascii_lowercase();
    let existing = list_recipients(db, user_id, true).await?;
    let is_default = make_default || existing.is_empty();
    if is_default {
        worker::query!(
            db,
            "UPDATE recipients SET is_default = 0 WHERE user_id = ?1",
            &user_id
        )?
        .run()
        .await?;
    }
    worker::query!(
        db,
        "INSERT INTO recipients (id, user_id, email, is_default, is_verified, can_reply_send, active, created_at) VALUES (?1, ?2, ?3, ?4, ?5, 1, 1, ?6)",
        &id,
        &user_id,
        &email,
        &flag(is_default),
        &flag(verified),
        &ts(now)
    )?
    .run()
    .await?;
    let num_id = super::num_id_for(db, "recipients", &id).await?;
    Ok(Recipient {
        id,
        num_id,
        user_id: user_id.to_string(),
        email,
        is_default,
        is_verified: verified,
        can_reply_send: true,
        active: true,
        pgp_public_key: None,
        pgp_fingerprint: None,
        created_at: now,
    })
}

pub async fn set_default_recipient(db: &D1Database, user_id: &str, id: &str) -> Result<()> {
    worker::query!(
        db,
        "UPDATE recipients SET is_default = CASE WHEN id = ?2 THEN 1 ELSE 0 END WHERE user_id = ?1",
        &user_id,
        &id
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn update_email(db: &D1Database, user_id: &str, id: &str, email: &str) -> Result<()> {
    worker::query!(
        db,
        "UPDATE recipients SET email = ?3 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &email.trim().to_ascii_lowercase()
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn set_recipient_flags(
    db: &D1Database,
    user_id: &str,
    id: &str,
    active: bool,
    can_reply_send: bool,
    verified: bool,
) -> Result<()> {
    worker::query!(
        db,
        "UPDATE recipients SET active = ?3, can_reply_send = ?4, is_verified = ?5 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &flag(active),
        &flag(can_reply_send),
        &flag(verified)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn delete_recipient(
    db: &D1Database,
    user_id: &str,
    id: &str,
    transfer_aliases_to: Option<&str>,
) -> Result<()> {
    if let Some(target) = transfer_aliases_to {
        if !target.is_empty() && target != "-1" {
            let _ = worker::query!(
                db,
                "UPDATE OR IGNORE alias_recipients SET recipient_id = ?3 WHERE recipient_id = ?1 AND alias_id IN (SELECT id FROM aliases WHERE user_id = ?2)",
                &id,
                &user_id,
                &target
            )?
            .run()
            .await;
        }
    }
    worker::query!(
        db,
        "DELETE FROM recipients WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn count_aliases_for_recipient(db: &D1Database, recipient_id: &str) -> Result<i64> {
    first_count(
        worker::query!(
            db,
            "SELECT COUNT(*) AS c FROM alias_recipients WHERE recipient_id = ?1",
            &recipient_id
        )?,
        "c",
    )
    .await
}

pub async fn recipients_for_alias(db: &D1Database, alias_id: &str) -> Result<Vec<RecipientRef>> {
    let res = worker::query!(
        db,
        "SELECT r.id AS id, r.num_id AS num_id, r.email AS email, r.pgp_public_key AS pgp_public_key, r.pgp_fingerprint AS pgp_fingerprint FROM alias_recipients ar JOIN recipients r ON r.id = ar.recipient_id WHERE ar.alias_id = ?1 ORDER BY r.is_default DESC, r.created_at ASC",
        &alias_id
    )?
    .all()
    .await?;
    res.results::<RecipientRef>()
}

pub async fn set_recipient_pgp(
    db: &D1Database,
    user_id: &str,
    id: &str,
    public_key: Option<&str>,
    fingerprint: Option<&str>,
) -> Result<()> {
    worker::query!(
        db,
        "UPDATE recipients SET pgp_public_key = ?3, pgp_fingerprint = ?4 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &public_key,
        &fingerprint
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn count_recipients(db: &D1Database, user_id: &str) -> Result<i64> {
    first_count(
        worker::query!(
            db,
            "SELECT COUNT(*) AS c FROM recipients WHERE user_id = ?1 AND active = 1",
            &user_id
        )?,
        "c",
    )
    .await
}
