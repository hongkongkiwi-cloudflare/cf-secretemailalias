use super::{first_count, flag, ts};
use alias_core::models::Domain;
use alias_core::util::{new_id, now_secs};
use worker::d1::D1Database;
use worker::Result;

pub async fn list_domains_for_user(db: &D1Database, user_id: &str) -> Result<Vec<Domain>> {
    let res = worker::query!(
        db,
        "SELECT * FROM domains WHERE is_shared = 1 OR owner_user_id = ?1 ORDER BY name ASC",
        &user_id
    )?
    .all()
    .await?;
    res.results::<Domain>()
}

pub async fn list_all_domains(db: &D1Database) -> Result<Vec<Domain>> {
    let res = worker::query!(db, "SELECT * FROM domains ORDER BY name ASC")
        .all()
        .await?;
    res.results::<Domain>()
}

pub async fn find_domain_by_id(db: &D1Database, id: &str) -> Result<Option<Domain>> {
    worker::query!(
        db,
        "SELECT * FROM domains WHERE id = ?1 OR CAST(num_id AS TEXT) = ?1",
        &id
    )?
    .first::<Domain>(None)
    .await
}

pub async fn find_domain_by_name(db: &D1Database, name: &str) -> Result<Option<Domain>> {
    worker::query!(db, "SELECT * FROM domains WHERE name = ?1", &name)?
        .first::<Domain>(None)
        .await
}

pub async fn create_domain(
    db: &D1Database,
    name: &str,
    owner_user_id: Option<&str>,
    is_shared: bool,
    auto_create: bool,
    catch_all: bool,
) -> Result<Domain> {
    let id = new_id();
    let now = now_secs();
    let name = alias_core::email_rules::normalize_domain(name);
    worker::query!(
        db,
        "INSERT INTO domains (id, name, owner_user_id, is_shared, is_verified, catch_all, auto_create, random_prefix_generation, sending_verified, created_at) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, 0, 0, ?7)",
        &id,
        &name,
        &owner_user_id,
        &flag(is_shared),
        &flag(catch_all),
        &flag(auto_create),
        &ts(now)
    )?
    .run()
    .await?;
    let num_id = super::num_id_for(db, "domains", &id).await?;
    Ok(Domain {
        id,
        num_id,
        name,
        display_name: None,
        owner_user_id: owner_user_id.map(|s| s.to_string()),
        description: None,
        from_name: None,
        auto_create_regex: None,
        default_recipient_id: None,
        is_shared,
        is_verified: true,
        catch_all,
        auto_create,
        random_prefix_generation: false,
        sending_verified: false,
        cloudflare_zone_id: None,
        routing_enabled: false,
        created_at: now,
    })
}

pub async fn save_domain(db: &D1Database, d: &Domain) -> Result<()> {
    worker::query!(
        db,
        "UPDATE domains SET name = ?2, display_name = ?10, owner_user_id = ?3, is_shared = ?4, is_verified = ?5, catch_all = ?6, auto_create = ?7, random_prefix_generation = ?8, sending_verified = ?9, description = ?11, from_name = ?12, auto_create_regex = ?13, default_recipient_id = ?14, cloudflare_zone_id = ?15, routing_enabled = ?16 WHERE id = ?1",
        &d.id,
        &d.name,
        &d.owner_user_id,
        &flag(d.is_shared),
        &flag(d.is_verified),
        &flag(d.catch_all),
        &flag(d.auto_create),
        &flag(d.random_prefix_generation),
        &flag(d.sending_verified),
        &d.display_name,
        &d.description,
        &d.from_name,
        &d.auto_create_regex,
        &d.default_recipient_id,
        &d.cloudflare_zone_id,
        &flag(d.routing_enabled)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn domain_mailboxes(
    db: &D1Database,
    domain_id: &str,
) -> Result<Vec<alias_core::models::RecipientRef>> {
    let res = worker::query!(
        db,
        "SELECT r.id AS id, r.num_id AS num_id, r.email AS email, r.pgp_public_key AS pgp_public_key, r.pgp_fingerprint AS pgp_fingerprint FROM domain_recipients dr JOIN recipients r ON r.id = dr.recipient_id WHERE dr.domain_id = ?1 ORDER BY r.is_default DESC, r.created_at ASC",
        &domain_id
    )?
    .all()
    .await?;
    res.results::<alias_core::models::RecipientRef>()
}

pub async fn set_domain_mailboxes(
    db: &D1Database,
    domain_id: &str,
    recipient_ids: &[String],
) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM domain_recipients WHERE domain_id = ?1",
        &domain_id
    )?
    .run()
    .await?;
    for rid in recipient_ids {
        worker::query!(
            db,
            "INSERT OR IGNORE INTO domain_recipients (domain_id, recipient_id) VALUES (?1, ?2)",
            &domain_id,
            &rid
        )?
        .run()
        .await?;
    }
    Ok(())
}

pub async fn count_aliases_for_domain_user(
    db: &D1Database,
    user_id: &str,
    domain: &str,
) -> Result<i64> {
    first_count(
        worker::query!(
            db,
            "SELECT COUNT(*) AS c FROM aliases WHERE user_id = ?1 AND domain = ?2 AND deleted_at IS NULL",
            &user_id,
            &domain
        )?,
        "c",
    )
    .await
}

pub async fn delete_domain(db: &D1Database, id: &str) -> Result<()> {
    worker::query!(db, "DELETE FROM domains WHERE id = ?1", &id)?
        .run()
        .await?;
    Ok(())
}

pub async fn count_domains(db: &D1Database) -> Result<i64> {
    first_count(worker::query!(db, "SELECT COUNT(*) AS c FROM domains"), "c").await
}

/// Ensures the configured shared alias domain exists in the database.
pub async fn ensure_default_domain(db: &D1Database, alias_domain: Option<&str>) -> Result<()> {
    let Some(raw) = alias_domain else {
        return Ok(());
    };
    let name = alias_core::email_rules::normalize_domain(raw);
    if name.is_empty() || !alias_core::email_rules::is_valid_email(&format!("a@{}", name)) {
        return Ok(());
    }
    if find_domain_by_name(db, &name).await?.is_none() {
        let _ = create_domain(db, &name, None, true, true, true).await;
    }
    Ok(())
}
