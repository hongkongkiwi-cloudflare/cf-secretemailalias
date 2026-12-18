use super::{first_count, flag, ts};
use alias_core::models::Contact;
use alias_core::util::{new_id, now_secs, random_urlsafe_token};
use worker::d1::D1Database;
use worker::Result;

pub async fn list_contacts(
    db: &D1Database,
    alias_id: &str,
    limit: i32,
    offset: i32,
) -> Result<Vec<Contact>> {
    let res = worker::query!(
        db,
        "SELECT * FROM contacts WHERE alias_id = ?1 ORDER BY created_at DESC LIMIT ?2 OFFSET ?3",
        &alias_id,
        &limit,
        &offset
    )?
    .all()
    .await?;
    res.results::<Contact>()
}

pub async fn get_contact_for_user(
    db: &D1Database,
    user_id: &str,
    id: &str,
) -> Result<Option<Contact>> {
    worker::query!(
        db,
        "SELECT * FROM contacts WHERE user_id = ?2 AND (id = ?1 OR CAST(num_id AS TEXT) = ?1)",
        &id,
        &user_id
    )?
    .first::<Contact>(None)
    .await
}

pub async fn get_contact_for_alias(
    db: &D1Database,
    alias_id: &str,
    id: &str,
) -> Result<Option<Contact>> {
    worker::query!(
        db,
        "SELECT * FROM contacts WHERE id = ?1 AND alias_id = ?2",
        &id,
        &alias_id
    )?
    .first::<Contact>(None)
    .await
}

pub async fn get_contact_by_token(db: &D1Database, token: &str) -> Result<Option<Contact>> {
    worker::query!(
        db,
        "SELECT * FROM contacts WHERE reverse_alias_token = ?1",
        &token
    )?
    .first::<Contact>(None)
    .await
}

pub async fn find_contact_by_alias_email(
    db: &D1Database,
    alias_id: &str,
    email: &str,
) -> Result<Option<Contact>> {
    worker::query!(
        db,
        "SELECT * FROM contacts WHERE alias_id = ?1 AND email = ?2",
        &alias_id,
        &email.trim().to_ascii_lowercase()
    )?
    .first::<Contact>(None)
    .await
}

pub async fn create_contact(
    db: &D1Database,
    alias_id: &str,
    user_id: &str,
    email: &str,
    name: Option<&str>,
) -> Result<(Contact, bool)> {
    let email = email.trim().to_ascii_lowercase();
    if let Some(existing) = find_contact_by_alias_email(db, alias_id, &email).await? {
        return Ok((existing, true));
    }
    let id = new_id();
    let now = now_secs();
    let token = random_urlsafe_token(16);
    worker::query!(
        db,
        "INSERT INTO contacts (id, alias_id, user_id, email, name, reverse_alias_token, block_forward, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
        &id,
        &alias_id,
        &user_id,
        &email,
        &name,
        &token,
        &ts(now)
    )?
    .run()
    .await?;
    let num_id = super::num_id_for(db, "contacts", &id).await?;
    Ok((
        Contact {
            id,
            num_id,
            alias_id: alias_id.to_string(),
            user_id: user_id.to_string(),
            email,
            name: name.map(|s| s.to_string()),
            reverse_alias_token: token,
            block_forward: false,
            pgp_public_key: None,
            pgp_fingerprint: None,
            last_email_sent_at: None,
            created_at: now,
        },
        false,
    ))
}

pub async fn set_contact_pgp(
    db: &D1Database,
    user_id: &str,
    id: &str,
    public_key: Option<&str>,
    fingerprint: Option<&str>,
) -> Result<()> {
    worker::query!(
        db,
        "UPDATE contacts SET pgp_public_key = ?3, pgp_fingerprint = ?4 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &public_key,
        &fingerprint
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn set_block_forward(
    db: &D1Database,
    user_id: &str,
    id: &str,
    block: bool,
) -> Result<()> {
    worker::query!(
        db,
        "UPDATE contacts SET block_forward = ?3 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &flag(block)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn update_contact_name(db: &D1Database, id: &str, name: Option<&str>) -> Result<()> {
    worker::query!(
        db,
        "UPDATE contacts SET name = COALESCE(?2, name) WHERE id = ?1",
        &id,
        &name
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn update_last_sent(db: &D1Database, id: &str, now: i64) -> Result<()> {
    worker::query!(
        db,
        "UPDATE contacts SET last_email_sent_at = ?2 WHERE id = ?1",
        &id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn delete_contact(db: &D1Database, user_id: &str, id: &str) -> Result<bool> {
    if get_contact_for_user(db, user_id, id).await?.is_none() {
        return Ok(false);
    }
    worker::query!(
        db,
        "DELETE FROM contacts WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .run()
    .await?;
    Ok(true)
}

pub async fn count_contacts_for_alias(db: &D1Database, alias_id: &str) -> Result<i64> {
    first_count(
        worker::query!(
            db,
            "SELECT COUNT(*) AS c FROM contacts WHERE alias_id = ?1",
            &alias_id
        )?,
        "c",
    )
    .await
}
