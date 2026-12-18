use super::{first_count, flag, ts};
use crate::error::{ApiError, ApiResult};
use alias_core::models::{User, UserSettings};
use alias_core::util::{new_id, now_secs};
use worker::d1::D1Database;
use worker::Result;

pub async fn count_users(db: &D1Database) -> Result<i64> {
    first_count(worker::query!(db, "SELECT COUNT(*) AS c FROM users"), "c").await
}

pub async fn find_user_by_id(db: &D1Database, id: &str) -> Result<Option<User>> {
    worker::query!(db, "SELECT * FROM users WHERE id = ?1", &id)?
        .first::<User>(None)
        .await
}

pub async fn find_user_by_email(db: &D1Database, email: &str) -> Result<Option<User>> {
    worker::query!(db, "SELECT * FROM users WHERE email = ?1", &email)?
        .first::<User>(None)
        .await
}

pub async fn find_user_by_username_or_email(
    db: &D1Database,
    username: &str,
) -> Result<Option<User>> {
    worker::query!(
        db,
        "SELECT * FROM users WHERE username = ?1 OR email = ?1",
        &username
    )?
    .first::<User>(None)
    .await
}

pub async fn list_users(db: &D1Database) -> Result<Vec<User>> {
    let res = worker::query!(db, "SELECT * FROM users ORDER BY created_at ASC")
        .all()
        .await?;
    res.results::<User>()
}

pub struct NewUser<'a> {
    pub email: &'a str,
    pub username: Option<&'a str>,
    pub name: Option<&'a str>,
    pub password_hash: Option<&'a str>,
    pub password_algo: Option<&'a str>,
    pub is_admin: bool,
}

pub async fn create_user(db: &D1Database, new: NewUser<'_>) -> ApiResult<User> {
    let now = now_secs();
    let id = new_id();
    let email = new.email.trim().to_ascii_lowercase();
    let insert = worker::query!(
        db,
        "INSERT INTO users (id, email, username, name, password_hash, password_algo, is_admin, is_premium, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9)",
        &id,
        &email,
        &new.username,
        &new.name,
        &new.password_hash,
        &new.password_algo,
        &flag(new.is_admin),
        &ts(now),
        &ts(now)
    )
    .map_err(ApiError::from)?;
    insert.run().await.map_err(|e| {
        let msg = e.to_string();
        if msg.contains("UNIQUE constraint failed") {
            if msg.contains("users.email") {
                ApiError::conflict("Email already registered")
            } else if msg.contains("users.username") {
                ApiError::conflict("Username already taken")
            } else {
                ApiError::conflict("User already exists")
            }
        } else {
            ApiError::from(e)
        }
    })?;
    let settings = worker::query!(
        db,
        "INSERT INTO user_settings (user_id, alias_generator, random_alias_suffix, sender_format, notification, theme) VALUES (?1, 'uuid', 'random_string', 'AT', 1, 'system')",
        &id
    )
    .map_err(ApiError::from)?;
    let _ = settings.run().await;
    Ok(User {
        id,
        email,
        username: new.username.map(|s| s.to_string()),
        name: new.name.map(|s| s.to_string()),
        password_hash: new.password_hash.map(|s| s.to_string()),
        password_algo: new.password_algo.map(|s| s.to_string()),
        is_admin: new.is_admin,
        is_premium: true,
        totp_secret: None,
        totp_enabled: false,
        email_verified: true,
        created_at: now,
        updated_at: now,
    })
}

pub async fn update_password(db: &D1Database, user_id: &str, hash: &str, algo: &str) -> Result<()> {
    let now = now_secs();
    worker::query!(
        db,
        "UPDATE users SET password_hash = ?2, password_algo = ?3, updated_at = ?4 WHERE id = ?1",
        &user_id,
        &hash,
        &algo,
        &ts(now)
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn set_totp(
    db: &D1Database,
    user_id: &str,
    secret: Option<&str>,
    enabled: bool,
) -> Result<()> {
    worker::query!(
        db,
        "UPDATE users SET totp_secret = ?2, totp_enabled = ?3, updated_at = ?4 WHERE id = ?1",
        &user_id,
        &secret,
        &flag(enabled),
        &ts(now_secs())
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn set_email_verified(db: &D1Database, user_id: &str, verified: bool) -> Result<()> {
    worker::query!(
        db,
        "UPDATE users SET email_verified = ?2, updated_at = ?3 WHERE id = ?1",
        &user_id,
        &flag(verified),
        &ts(now_secs())
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn set_admin(db: &D1Database, user_id: &str, is_admin: bool) -> Result<()> {
    worker::query!(
        db,
        "UPDATE users SET is_admin = ?2, updated_at = ?3 WHERE id = ?1",
        &user_id,
        &flag(is_admin),
        &ts(now_secs())
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn update_profile(
    db: &D1Database,
    user_id: &str,
    name: Option<&str>,
    username: Option<&str>,
) -> Result<()> {
    worker::query!(
        db,
        "UPDATE users SET name = COALESCE(?2, name), username = COALESCE(?3, username), updated_at = ?4 WHERE id = ?1",
        &user_id,
        &name,
        &username,
        &ts(now_secs())
    )?
    .run()
    .await?;
    Ok(())
}

pub async fn delete_user(db: &D1Database, user_id: &str) -> Result<()> {
    worker::query!(db, "DELETE FROM users WHERE id = ?1", &user_id)?
        .run()
        .await?;
    Ok(())
}

pub async fn get_settings(db: &D1Database, user_id: &str) -> Result<UserSettings> {
    let existing = worker::query!(
        db,
        "SELECT * FROM user_settings WHERE user_id = ?1",
        &user_id
    )?
    .first::<UserSettings>(None)
    .await?;
    if let Some(s) = existing {
        return Ok(s);
    }
    let defaults = UserSettings {
        user_id: user_id.to_string(),
        alias_generator: "uuid".to_string(),
        random_alias_suffix: "random_string".to_string(),
        default_domain_id: None,
        sender_format: "AT".to_string(),
        notification: true,
        theme: "system".to_string(),
        archive_enabled: false,
        archive_retention_days: 30,
    };
    worker::query!(
        db,
        "INSERT OR IGNORE INTO user_settings (user_id, alias_generator, random_alias_suffix, sender_format, notification, theme) VALUES (?1, 'uuid', 'random_string', 'AT', 1, 'system')",
        &user_id
    )?
    .run()
    .await?;
    Ok(defaults)
}

pub async fn save_settings(db: &D1Database, s: &UserSettings) -> Result<()> {
    worker::query!(
        db,
        "INSERT INTO user_settings (user_id, alias_generator, random_alias_suffix, default_domain_id, sender_format, notification, theme, archive_enabled, archive_retention_days) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT(user_id) DO UPDATE SET alias_generator = excluded.alias_generator, random_alias_suffix = excluded.random_alias_suffix, default_domain_id = excluded.default_domain_id, sender_format = excluded.sender_format, notification = excluded.notification, theme = excluded.theme, archive_enabled = excluded.archive_enabled, archive_retention_days = excluded.archive_retention_days",
        &s.user_id,
        &s.alias_generator,
        &s.random_alias_suffix,
        &s.default_domain_id,
        &s.sender_format,
        &flag(s.notification),
        &s.theme,
        &flag(s.archive_enabled),
        &(s.archive_retention_days.clamp(1, 3650) as f64)
    )?
    .run()
    .await?;
    Ok(())
}
