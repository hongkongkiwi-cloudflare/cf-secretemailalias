use super::{first_count, flag, ts};
use alias_core::models::Label;
use alias_core::util::{new_id, now_secs};
use worker::d1::D1Database;
use worker::Result;

pub async fn list_labels(db: &D1Database, user_id: &str) -> Result<Vec<Label>> {
    let res = worker::query!(
        db,
        "SELECT * FROM labels WHERE user_id = ?1 ORDER BY name ASC",
        &user_id
    )?
    .all()
    .await?;
    res.results::<Label>()
}

pub async fn get_label(db: &D1Database, user_id: &str, id: &str) -> Result<Option<Label>> {
    worker::query!(
        db,
        "SELECT * FROM labels WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .first::<Label>(None)
    .await
}

pub async fn create_label(
    db: &D1Database,
    user_id: &str,
    name: &str,
    colour: &str,
) -> Result<Label> {
    let id = new_id();
    let now = now_secs();
    let name = name.trim();
    let colour = if colour.trim().is_empty() {
        "#6b7280"
    } else {
        colour.trim()
    };
    worker::query!(
        db,
        "INSERT INTO labels (id, user_id, name, colour, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        &id,
        &user_id,
        &name,
        &colour,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(Label {
        id,
        user_id: user_id.to_string(),
        name: name.to_string(),
        colour: colour.to_string(),
        created_at: now,
    })
}

pub async fn update_label(
    db: &D1Database,
    user_id: &str,
    id: &str,
    name: Option<&str>,
    colour: Option<&str>,
) -> Result<bool> {
    let res = worker::query!(
        db,
        "UPDATE labels SET name = COALESCE(?3, name), colour = COALESCE(?4, colour) WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id,
        &name,
        &colour
    )?
    .run()
    .await?;
    Ok(res.meta()?.and_then(|m| m.changes).unwrap_or(1) > 0)
}

pub async fn delete_label(db: &D1Database, user_id: &str, id: &str) -> Result<bool> {
    let owned = get_label(db, user_id, id).await?.is_some();
    if !owned {
        return Ok(false);
    }
    worker::query!(db, "DELETE FROM alias_labels WHERE label_id = ?1", &id)?
        .run()
        .await?;
    worker::query!(
        db,
        "DELETE FROM labels WHERE id = ?1 AND user_id = ?2",
        &id,
        &user_id
    )?
    .run()
    .await?;
    Ok(true)
}

pub async fn labels_for_alias(db: &D1Database, alias_id: &str) -> Result<Vec<Label>> {
    let res = worker::query!(
        db,
        "SELECT l.* FROM alias_labels al JOIN labels l ON l.id = al.label_id WHERE al.alias_id = ?1 ORDER BY l.name ASC",
        &alias_id
    )?
    .all()
    .await?;
    res.results::<Label>()
}

pub async fn count_labels(db: &D1Database, user_id: &str) -> Result<i64> {
    first_count(
        worker::query!(
            db,
            "SELECT COUNT(*) AS c FROM labels WHERE user_id = ?1",
            &user_id
        )?,
        "c",
    )
    .await
}

#[allow(dead_code)]
pub fn flag_for_tests(v: bool) -> i32 {
    flag(v)
}
