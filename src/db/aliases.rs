use super::{first_count, flag, labels, opt_ts, recipients, ts};
use crate::error::{ApiError, ApiResult};
use alias_core::email_rules::reply_address;
use alias_core::models::{ActivitySummary, Alias, ContactRef, Label, RecipientRef};
use alias_core::util::{new_id, now_secs};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use worker::d1::D1Database;
use worker::Result;

#[derive(Debug, Clone)]
pub struct AliasListParams {
    pub user_id: String,
    pub deleted: String,
    pub active: String,
    pub pinned: String,
    pub search: String,
    pub domain: String,
    pub sort_col: String,
    pub sort_dir: String,
    pub limit: i32,
    pub offset: i32,
}

impl Default for AliasListParams {
    fn default() -> Self {
        AliasListParams {
            user_id: String::new(),
            deleted: "without".into(),
            active: String::new(),
            pinned: String::new(),
            search: String::new(),
            domain: String::new(),
            sort_col: "created_at".into(),
            sort_dir: "DESC".into(),
            limit: 20,
            offset: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AliasListResult {
    pub aliases: Vec<Alias>,
    pub total: i64,
}

fn sort_expr(col: &str) -> &'static str {
    match col {
        "email" => "email",
        "local_part" => "local_part",
        "domain" => "domain",
        "active" => "enabled",
        "pinned" => "pinned",
        "emails_forwarded" => "nb_forward",
        "emails_blocked" => "nb_block",
        "emails_replied" => "nb_reply",
        "emails_sent" => "nb_sent",
        "last_forwarded" => "last_forwarded_at",
        "last_blocked" => "last_blocked_at",
        "last_replied" => "last_replied_at",
        "last_sent" => "last_sent_at",
        "last_used" => "COALESCE(last_forwarded_at, last_replied_at, last_blocked_at, last_sent_at, updated_at)",
        "updated_at" => "updated_at",
        "deleted_at" => "deleted_at",
        "sl_default" => "pinned DESC, created_at",
        _ => "created_at",
    }
}

fn sort_direction(dir: &str) -> &'static str {
    if dir.trim().eq_ignore_ascii_case("asc") {
        "ASC"
    } else {
        "DESC"
    }
}

pub async fn list_aliases(db: &D1Database, p: &AliasListParams) -> Result<AliasListResult> {
    let where_clause = "user_id = ?1 \
        AND (?2 = 'with' OR (?2 = 'without' AND deleted_at IS NULL) OR (?2 = 'only' AND deleted_at IS NOT NULL)) \
        AND (?3 = '' OR (?3 = 'true' AND enabled = 1 AND deleted_at IS NULL) OR (?3 = 'false' AND enabled = 0)) \
        AND (?4 = '' OR (?4 = 'true' AND pinned = 1) OR (?4 = 'false' AND pinned = 0)) \
        AND (?5 = '' OR email LIKE '%' || ?5 || '%' OR COALESCE(description,'') LIKE '%' || ?5 || '%' OR COALESCE(note,'') LIKE '%' || ?5 || '%' OR COALESCE(from_name,'') LIKE '%' || ?5 || '%') \
        AND (?6 = '' OR domain = ?6)";

    let count_sql = format!("SELECT COUNT(*) AS c FROM aliases WHERE {}", where_clause);
    let total = first_count(
        worker::query!(
            db,
            count_sql.as_str(),
            &p.user_id,
            &p.deleted,
            &p.active,
            &p.pinned,
            &p.search,
            &p.domain
        )?,
        "c",
    )
    .await?;

    let order = format!(
        "{} {}, id DESC",
        sort_expr(&p.sort_col),
        sort_direction(&p.sort_dir)
    );
    let list_sql = format!(
        "SELECT * FROM aliases WHERE {} ORDER BY {} LIMIT ?7 OFFSET ?8",
        where_clause, order
    );
    let res = worker::query!(
        db,
        list_sql.as_str(),
        &p.user_id,
        &p.deleted,
        &p.active,
        &p.pinned,
        &p.search,
        &p.domain,
        &p.limit,
        &p.offset
    )?
    .all()
    .await?;
    let mut aliases = res.results::<Alias>()?;
    hydrate_alias_list(db, &p.user_id, &mut aliases).await?;
    Ok(AliasListResult { aliases, total })
}

pub async fn hydrate_alias_list(
    db: &D1Database,
    user_id: &str,
    aliases: &mut [Alias],
) -> Result<()> {
    #[derive(Deserialize)]
    struct RecRow {
        alias_id: String,
        id: String,
        num_id: Option<i64>,
        email: String,
        pgp_public_key: Option<String>,
        pgp_fingerprint: Option<String>,
    }
    #[derive(Deserialize)]
    struct LabelRow {
        alias_id: String,
        id: String,
        user_id: String,
        name: String,
        colour: String,
        created_at: i64,
    }

    let mut rec_map: HashMap<String, Vec<RecipientRef>> = HashMap::new();
    let rec_res = worker::query!(
        db,
        "SELECT ar.alias_id AS alias_id, r.id AS id, r.num_id AS num_id, r.email AS email, r.pgp_public_key AS pgp_public_key, r.pgp_fingerprint AS pgp_fingerprint FROM alias_recipients ar JOIN recipients r ON r.id = ar.recipient_id JOIN aliases a ON a.id = ar.alias_id WHERE a.user_id = ?1 ORDER BY r.is_default DESC, r.created_at ASC",
        &user_id
    )?
    .all()
    .await?;
    for r in rec_res.results::<RecRow>()? {
        rec_map.entry(r.alias_id).or_default().push(RecipientRef {
            id: r.id,
            num_id: r.num_id,
            email: r.email,
            pgp_public_key: r.pgp_public_key,
            pgp_fingerprint: r.pgp_fingerprint,
        });
    }

    let mut label_map: HashMap<String, Vec<Label>> = HashMap::new();
    let label_res = worker::query!(
        db,
        "SELECT al.alias_id AS alias_id, l.id AS id, l.user_id AS user_id, l.name AS name, l.colour AS colour, l.created_at AS created_at FROM alias_labels al JOIN labels l ON l.id = al.label_id JOIN aliases a ON a.id = al.alias_id WHERE a.user_id = ?1",
        &user_id
    )?
    .all()
    .await?;
    for r in label_res.results::<LabelRow>()? {
        label_map.entry(r.alias_id).or_default().push(Label {
            id: r.id,
            user_id: r.user_id,
            name: r.name,
            colour: r.colour,
            created_at: r.created_at,
        });
    }

    let default_recipient = recipients::default_recipient(db, user_id).await?;
    for alias in aliases.iter_mut() {
        alias.recipients = rec_map.remove(&alias.id).unwrap_or_default();
        if alias.recipients.is_empty() {
            if let Some(dr) = &default_recipient {
                alias.recipients.push(RecipientRef {
                    id: dr.id.clone(),
                    num_id: dr.num_id,
                    email: dr.email.clone(),
                    pgp_public_key: dr.pgp_public_key.clone(),
                    pgp_fingerprint: dr.pgp_fingerprint.clone(),
                });
            }
        }
        alias.labels = label_map.remove(&alias.id).unwrap_or_default();
    }
    Ok(())
}

pub async fn hydrate_single_alias(db: &D1Database, alias: &mut Alias) -> Result<()> {
    alias.recipients = recipients::recipients_for_alias(db, &alias.id).await?;
    if alias.recipients.is_empty() {
        if let Some(dr) = recipients::default_recipient(db, &alias.user_id).await? {
            alias.recipients.push(RecipientRef {
                id: dr.id,
                num_id: dr.num_id,
                email: dr.email,
                pgp_public_key: dr.pgp_public_key,
                pgp_fingerprint: dr.pgp_fingerprint,
            });
        }
    }
    alias.labels = labels::labels_for_alias(db, &alias.id).await?;
    alias.latest_activity = latest_activity_summary(db, alias).await?;
    Ok(())
}

async fn latest_activity_summary(
    db: &D1Database,
    alias: &Alias,
) -> Result<Option<ActivitySummary>> {
    #[derive(Deserialize)]
    struct Row {
        action: String,
        timestamp: i64,
        c_email: Option<String>,
        c_name: Option<String>,
        c_token: Option<String>,
    }
    let row = worker::query!(
        db,
        "SELECT act.action AS action, act.timestamp AS timestamp, c.email AS c_email, c.name AS c_name, c.reverse_alias_token AS c_token FROM activities act LEFT JOIN contacts c ON c.id = act.contact_id WHERE act.alias_id = ?1 ORDER BY act.timestamp DESC, act.id DESC LIMIT 1",
        &alias.id
    )?
    .first::<Row>(None)
    .await?;
    Ok(row.map(|r| {
        let contact = r.c_email.map(|email| ContactRef {
            email,
            name: r.c_name,
            reverse_alias: r.c_token.map(|t| reply_address(&t, &alias.domain)),
        });
        ActivitySummary {
            action: r.action,
            contact,
            timestamp: r.timestamp,
        }
    }))
}

pub async fn find_alias_by_id(db: &D1Database, id: &str) -> Result<Option<Alias>> {
    worker::query!(db, "SELECT * FROM aliases WHERE id = ?1", &id)?
        .first::<Alias>(None)
        .await
}

pub async fn find_alias_by_email(db: &D1Database, email: &str) -> Result<Option<Alias>> {
    worker::query!(db, "SELECT * FROM aliases WHERE email = ?1", &email)?
        .first::<Alias>(None)
        .await
}

pub async fn get_alias_for_user(db: &D1Database, user_id: &str, id: &str) -> Result<Option<Alias>> {
    worker::query!(
        db,
        "SELECT * FROM aliases WHERE user_id = ?2 AND (id = ?1 OR CAST(num_id AS TEXT) = ?1)",
        &id,
        &user_id
    )?
    .first::<Alias>(None)
    .await
}

pub async fn get_alias_hydrated(db: &D1Database, user_id: &str, id: &str) -> Result<Option<Alias>> {
    let mut alias = match get_alias_for_user(db, user_id, id).await? {
        Some(a) => a,
        None => return Ok(None),
    };
    hydrate_single_alias(db, &mut alias).await?;
    Ok(Some(alias))
}

pub async fn get_alias_by_id_hydrated(db: &D1Database, id: &str) -> Result<Option<Alias>> {
    let mut alias = match find_alias_by_id(db, id).await? {
        Some(a) => a,
        None => return Ok(None),
    };
    hydrate_single_alias(db, &mut alias).await?;
    Ok(Some(alias))
}

pub async fn find_recommended_alias(
    db: &D1Database,
    user_id: &str,
    hostname: &str,
) -> Result<Option<Alias>> {
    if hostname.trim().is_empty() {
        return Ok(None);
    }
    worker::query!(
        db,
        "SELECT * FROM aliases WHERE user_id = ?1 AND deleted_at IS NULL AND (hostname = ?2 OR COALESCE(note,'') LIKE '%' || ?2 || '%' OR COALESCE(description,'') LIKE '%' || ?2 || '%') ORDER BY created_at DESC LIMIT 1",
        &user_id,
        &hostname
    )?
    .first::<Alias>(None)
    .await
}

pub struct NewAlias<'a> {
    pub user_id: &'a str,
    pub local_part: &'a str,
    pub domain: &'a str,
    pub note: Option<&'a str>,
    pub description: Option<&'a str>,
    pub from_name: Option<&'a str>,
    pub hostname: Option<&'a str>,
    pub recipient_ids: &'a [String],
    pub label_ids: &'a [String],
}

pub async fn create_alias(db: &D1Database, new: NewAlias<'_>) -> ApiResult<Alias> {
    let id = new_id();
    let now = now_secs();
    let local_part = new.local_part.trim().to_ascii_lowercase();
    let domain = alias_core::email_rules::normalize_domain(new.domain);
    let email = format!("{}@{}", local_part, domain);
    let insert = worker::query!(
        db,
        "INSERT INTO aliases (id, user_id, email, local_part, domain, enabled, pinned, note, description, from_name, disable_pgp, attached_recipients_only, nb_block, nb_forward, nb_reply, nb_sent, hostname, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, 1, 0, ?6, ?7, ?8, 0, 0, 0, 0, 0, 0, ?9, ?10, ?11)",
        &id,
        &new.user_id,
        &email,
        &local_part,
        &domain,
        &new.note,
        &new.description,
        &new.from_name,
        &new.hostname,
        &ts(now),
        &ts(now)
    )
    .map_err(ApiError::from)?;
    insert.run().await.map_err(|e| {
        let msg = e.to_string();
        if msg.contains("UNIQUE constraint failed") || msg.contains("constraint failed") {
            ApiError::conflict("Alias already exists")
        } else {
            ApiError::from(e)
        }
    })?;
    set_alias_recipients(db, &id, new.recipient_ids)
        .await
        .map_err(ApiError::from)?;
    set_alias_labels(db, &id, new.label_ids)
        .await
        .map_err(ApiError::from)?;
    let mut alias = find_alias_by_id(db, &id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::internal("Alias not created"))?;
    hydrate_single_alias(db, &mut alias)
        .await
        .map_err(ApiError::from)?;
    Ok(alias)
}

pub async fn set_alias_recipients(
    db: &D1Database,
    alias_id: &str,
    recipient_ids: &[String],
) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM alias_recipients WHERE alias_id = ?1",
        &alias_id
    )?
    .run()
    .await?;
    for rid in recipient_ids {
        worker::query!(
            db,
            "INSERT OR IGNORE INTO alias_recipients (alias_id, recipient_id) VALUES (?1, ?2)",
            &alias_id,
            rid
        )?
        .run()
        .await?;
    }
    Ok(())
}

pub async fn set_alias_labels(db: &D1Database, alias_id: &str, label_ids: &[String]) -> Result<()> {
    worker::query!(
        db,
        "DELETE FROM alias_labels WHERE alias_id = ?1",
        &alias_id
    )?
    .run()
    .await?;
    for lid in label_ids {
        worker::query!(
            db,
            "INSERT OR IGNORE INTO alias_labels (alias_id, label_id) VALUES (?1, ?2)",
            &alias_id,
            lid
        )?
        .run()
        .await?;
    }
    Ok(())
}

pub async fn update_alias(db: &D1Database, a: &Alias) -> Result<()> {
    worker::query!(
        db,
        "UPDATE aliases SET enabled = ?2, pinned = ?3, note = ?4, description = ?5, from_name = ?6, disable_pgp = ?7, attached_recipients_only = ?8, nb_block = ?9, nb_forward = ?10, nb_reply = ?11, nb_sent = ?12, last_blocked_at = ?13, last_forwarded_at = ?14, last_replied_at = ?15, last_sent_at = ?16, hostname = ?17, updated_at = ?18, deleted_at = ?19 WHERE id = ?1 AND user_id = ?20",
        &a.id,
        &flag(a.enabled),
        &flag(a.pinned),
        &a.note,
        &a.description,
        &a.from_name,
        &flag(a.disable_pgp.unwrap_or(false)),
        &flag(a.attached_recipients_only),
        &(a.nb_block as f64),
        &(a.nb_forward as f64),
        &(a.nb_reply as f64),
        &(a.nb_sent as f64),
        &opt_ts(a.last_blocked_at),
        &opt_ts(a.last_forwarded_at),
        &opt_ts(a.last_replied_at),
        &opt_ts(a.last_sent_at),
        &a.hostname,
        &ts(a.updated_at),
        &opt_ts(a.deleted_at),
        &a.user_id
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn set_enabled(db: &D1Database, id: &str, user_id: &str, enabled: bool) -> Result<()> {
    let now = now_secs();
    worker::query!(
        db,
        "UPDATE aliases SET enabled = ?3, updated_at = ?4 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &flag(enabled),
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn set_pinned(db: &D1Database, id: &str, user_id: &str, pinned: bool) -> Result<()> {
    worker::query!(
        db,
        "UPDATE aliases SET pinned = ?3, updated_at = ?4 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &flag(pinned),
        &ts(now_secs())
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn set_attached_recipients_only(
    db: &D1Database,
    id: &str,
    user_id: &str,
    only: bool,
) -> Result<()> {
    worker::query!(
        db,
        "UPDATE aliases SET attached_recipients_only = ?3, updated_at = ?4 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &flag(only),
        &ts(now_secs())
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn soft_delete_alias(db: &D1Database, id: &str, user_id: &str) -> Result<()> {
    let now = now_secs();
    worker::query!(
        db,
        "UPDATE aliases SET deleted_at = ?3, enabled = 0, updated_at = ?3 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn restore_alias(db: &D1Database, id: &str, user_id: &str) -> Result<()> {
    let now = now_secs();
    worker::query!(
        db,
        "UPDATE aliases SET deleted_at = NULL, enabled = 1, updated_at = ?3 WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn hard_delete_alias(db: &D1Database, id: &str, user_id: &str) -> Result<()> {
    worker::query!(db, "DELETE FROM alias_recipients WHERE alias_id = ?1", &id)?
        .run()
        .await?;
    worker::query!(db, "DELETE FROM alias_labels WHERE alias_id = ?1", &id)?
        .run()
        .await?;
    worker::query!(db, "DELETE FROM contacts WHERE alias_id = ?1", &id)?
        .run()
        .await?;
    worker::query!(db, "DELETE FROM activities WHERE alias_id = ?1", &id)?
        .run()
        .await?;
    worker::query!(
        db,
        "DELETE FROM aliases WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn record_forward(db: &D1Database, alias_id: &str, now: i64) -> Result<()> {
    worker::query!(
        db,
        "UPDATE aliases SET nb_forward = nb_forward + 1, last_forwarded_at = ?2, updated_at = ?2 WHERE id = ?1",
        &alias_id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn record_reply(db: &D1Database, alias_id: &str, now: i64) -> Result<()> {
    worker::query!(
        db,
        "UPDATE aliases SET nb_reply = nb_reply + 1, last_replied_at = ?2, updated_at = ?2 WHERE id = ?1",
        &alias_id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn record_block(db: &D1Database, alias_id: &str, now: i64) -> Result<()> {
    worker::query!(
        db,
        "UPDATE aliases SET nb_block = nb_block + 1, last_blocked_at = ?2, updated_at = ?2 WHERE id = ?1",
        &alias_id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn record_sent(db: &D1Database, alias_id: &str, now: i64) -> Result<()> {
    worker::query!(
        db,
        "UPDATE aliases SET nb_sent = nb_sent + 1, last_sent_at = ?2, updated_at = ?2 WHERE id = ?1",
        &alias_id,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn deleted_aliases_for_domain(
    db: &D1Database,
    user_id: &str,
    domain: &str,
) -> Result<Vec<Alias>> {
    let res = worker::query!(
        db,
        "SELECT * FROM aliases WHERE user_id = ?1 AND domain = ?2 AND deleted_at IS NOT NULL ORDER BY deleted_at DESC",
        &user_id,
        &domain
    )?
    .all()
    .await?;
    res.results::<Alias>()
}

pub async fn count_aliases_for_user(db: &D1Database, user_id: &str) -> Result<i64> {
    first_count(
        worker::query!(
            db,
            "SELECT COUNT(*) AS c FROM aliases WHERE user_id = ?1 AND deleted_at IS NULL",
            &user_id
        )?,
        "c",
    )
    .await
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct UserStats {
    pub nb_alias: i64,
    pub nb_block: i64,
    pub nb_forward: i64,
    pub nb_reply: i64,
}

pub async fn stats_for_user(db: &D1Database, user_id: &str) -> Result<UserStats> {
    let row = worker::query!(
        db,
        "SELECT COUNT(*) AS nb_alias, COALESCE(SUM(nb_block), 0) AS nb_block, COALESCE(SUM(nb_forward), 0) AS nb_forward, COALESCE(SUM(nb_reply), 0) AS nb_reply FROM aliases WHERE user_id = ?1 AND deleted_at IS NULL",
        &user_id
    )?
    .first::<Value>(None)
    .await?;
    let get = |k: &str| -> i64 {
        row.as_ref()
            .and_then(|v| v.get(k))
            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
            .unwrap_or(0)
    };
    Ok(UserStats {
        nb_alias: get("nb_alias"),
        nb_block: get("nb_block"),
        nb_forward: get("nb_forward"),
        nb_reply: get("nb_reply"),
    })
}
