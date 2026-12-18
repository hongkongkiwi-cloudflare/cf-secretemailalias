use super::{empty_response, json_body, ok_json, opt_string_field, string_field};
use crate::auth;
use crate::config::App;
use crate::error::{json_response, ApiError, ApiResult};
use alias_core::signing::{sign_mfa, verify_mfa};
use alias_core::totp;
use alias_core::util::{format_iso8601, now_secs};
use serde_json::{json, Value};
use worker::{Method, Request, Response};

const LOGIN_LIMIT: i64 = 8;
const LOGIN_WINDOW: i64 = 900;
const MFA_LIMIT: i64 = 10;
const MFA_WINDOW: i64 = 900;
const MFA_TTL: i64 = 300;

async fn make_key(
    app: &App,
    user_id: &str,
    name: Option<String>,
    expires_at: Option<i64>,
) -> ApiResult<String> {
    let db = crate::db::db(app)?;
    let (raw, hash, prefix) = auth::generate_api_key();
    crate::db::api_keys::create_api_key(&db, user_id, name.as_deref(), &hash, &prefix, expires_at)
        .await
        .map_err(ApiError::from)?;
    Ok(raw)
}

fn expiration_seconds(raw: Option<&str>) -> Option<i64> {
    let now = alias_core::util::now_secs();
    match raw?.trim().to_ascii_lowercase().as_str() {
        "day" | "1" => Some(now + 86400),
        "week" | "7" => Some(now + 7 * 86400),
        "month" | "30" => Some(now + 30 * 86400),
        "year" | "365" => Some(now + 365 * 86400),
        _ => None,
    }
}

fn login_rate_key(req: &Request, login: &str) -> String {
    let ip = req
        .headers()
        .get("CF-Connecting-IP")
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".to_string());
    format!("login:{}:{}", ip.trim(), login.trim().to_ascii_lowercase())
}

async fn login_blocked(db: &worker::d1::D1Database, key: &str, now: i64) -> ApiResult<bool> {
    let count = crate::db::ratelimit::peek(db, key, now, LOGIN_WINDOW)
        .await
        .map_err(ApiError::from)?;
    Ok(count >= LOGIN_LIMIT)
}

async fn record_login_failure(db: &worker::d1::D1Database, key: &str, now: i64) {
    let _ = crate::db::ratelimit::hit(db, key, now, LOGIN_WINDOW).await;
}

/// Shared `/api/auth/login` path. Branches on payload shape:
/// SimpleLogin: {email, password, device}; addy.io: {username, password, device_name, expiration}.
pub async fn login(req: &mut Request, app: &App) -> ApiResult<Response> {
    let body = json_body(req).await?;
    let db = crate::db::db(app)?;
    let now = now_secs();

    let is_addy = body.get("username").is_some() || body.get("device_name").is_some();

    if is_addy {
        let username = string_field(&body, "username")
            .or_else(|| string_field(&body, "email"))
            .ok_or_else(|| ApiError::unprocessable("A username is required.", "username"))?;
        let password = string_field(&body, "password")
            .ok_or_else(|| ApiError::unprocessable("A password is required.", "password"))?;
        let rate_key = login_rate_key(req, &username);
        if login_blocked(&db, &rate_key, now).await? {
            return Err(ApiError::too_many(
                "Too many failed login attempts. Try again later.",
            ));
        }
        let user = crate::db::users::find_user_by_username_or_email(&db, &username)
            .await
            .map_err(ApiError::from)?;
        let Some(user) = user else {
            record_login_failure(&db, &rate_key, now).await;
            return Err(ApiError::new(
                422,
                "These credentials do not match our records.",
            ));
        };
        let Some(hash) = user.password_hash.as_deref() else {
            return Err(ApiError::new(
                422,
                "This account has no password set; sign in with an API key.",
            ));
        };
        if !auth::verify_password(hash, &password) {
            record_login_failure(&db, &rate_key, now).await;
            return Err(ApiError::new(
                422,
                "These credentials do not match our records.",
            ));
        }
        let _ = crate::db::ratelimit::reset(&db, &rate_key).await;
        if user.totp_enabled && user.totp_secret.is_some() {
            let mfa_key = sign_mfa(&app.config.app_secret, &user.id, now + MFA_TTL);
            return Ok(json_response(
                422,
                &json!({
                    "mfa_key": mfa_key,
                    "message": "Two factor authentication is required.",
                }),
            ));
        }
        let device =
            string_field(&body, "device_name").unwrap_or_else(|| "Browser Extension".to_string());
        let expires_at = expiration_seconds(string_field(&body, "expiration").as_deref());
        let raw = make_key(app, &user.id, Some(device), expires_at).await?;
        let mut resp = json!({ "api_key": raw });
        if let Some(exp) = expires_at {
            resp["expires_at"] = Value::String(format_iso8601(exp));
        } else {
            resp["expires_at"] = Value::Null;
        }
        return Ok(ok_json(&resp));
    }

    // SimpleLogin branch
    let email =
        string_field(&body, "email").ok_or_else(|| ApiError::bad_request("email is required"))?;
    let password = string_field(&body, "password")
        .ok_or_else(|| ApiError::bad_request("password is required"))?;
    let rate_key = login_rate_key(req, &email);
    if login_blocked(&db, &rate_key, now).await? {
        return Err(ApiError::too_many(
            "Too many failed login attempts. Try again later.",
        ));
    }
    let user = crate::db::users::find_user_by_email(&db, &email)
        .await
        .map_err(ApiError::from)?;
    let Some(user) = user else {
        record_login_failure(&db, &rate_key, now).await;
        return Err(ApiError::unauthorized("Email or Password incorrect"));
    };
    let Some(hash) = user.password_hash.as_deref() else {
        return Err(ApiError::unauthorized("Email or Password incorrect"));
    };
    if !auth::verify_password(hash, &password) {
        record_login_failure(&db, &rate_key, now).await;
        return Err(ApiError::unauthorized("Email or Password incorrect"));
    }
    let _ = crate::db::ratelimit::reset(&db, &rate_key).await;
    if user.totp_enabled && user.totp_secret.is_some() {
        let mfa_key = sign_mfa(&app.config.app_secret, &user.id, now + MFA_TTL);
        let resp = json!({
            "name": user.name.clone().unwrap_or_default(),
            "email": user.email,
            "mfa_enabled": true,
            "mfa_key": mfa_key,
            "api_key": "",
        });
        return Ok(ok_json(&resp));
    }
    let device = string_field(&body, "device").unwrap_or_else(|| "Browser Extension".to_string());
    let raw = make_key(app, &user.id, Some(device), None).await?;
    let resp = json!({
        "name": user.name.clone().unwrap_or_default(),
        "email": user.email,
        "mfa_enabled": false,
        "mfa_key": "",
        "api_key": raw,
    });
    Ok(ok_json(&resp))
}

/// POST /api/auth/mfa: completes login after TOTP verification for both SimpleLogin
/// ({mfa_token, mfa_key, device}) and addy.io ({otp, mfa_key, device_name, expiration}).
pub async fn mfa(req: &mut Request, app: &App) -> ApiResult<Response> {
    let body = json_body(req).await?;
    let db = crate::db::db(app)?;
    let now = now_secs();
    let is_addy = body.get("otp").is_some()
        || body.get("device_name").is_some()
        || body.get("expiration").is_some();

    let mfa_key = string_field(&body, "mfa_key")
        .ok_or_else(|| ApiError::new(422, "The mfa_key field is required."))?;
    let code = string_field(&body, "otp")
        .or_else(|| string_field(&body, "mfa_token"))
        .ok_or_else(|| ApiError::new(422, "The one-time password is required."))?;
    let user_id = verify_mfa(&app.config.app_secret, &mfa_key, now)
        .map_err(|_| ApiError::new(422, "The MFA session is invalid or has expired."))?;
    let user = crate::db::users::find_user_by_id(&db, &user_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(422, "The MFA session is invalid or has expired."))?;
    if !user.totp_enabled {
        return Err(ApiError::new(422, "MFA is not enabled for this account."));
    }
    let secret = user
        .totp_secret
        .as_deref()
        .ok_or_else(|| ApiError::new(422, "MFA is not configured for this account."))?;
    let rate_key = format!("mfa:{}", user.id);
    let attempts = crate::db::ratelimit::peek(&db, &rate_key, now, MFA_WINDOW)
        .await
        .map_err(ApiError::from)?;
    if attempts >= MFA_LIMIT {
        return Err(ApiError::too_many(
            "Too many failed authentication attempts. Try again later.",
        ));
    }
    if !totp::verify(secret, &code, now) {
        let _ = crate::db::ratelimit::hit(&db, &rate_key, now, MFA_WINDOW).await;
        if is_addy {
            return Err(ApiError::unprocessable(
                "The one-time password is invalid.",
                "otp",
            ));
        }
        return Err(ApiError::unauthorized("Invalid OTP code"));
    }
    let _ = crate::db::ratelimit::reset(&db, &rate_key).await;

    if is_addy {
        let device =
            string_field(&body, "device_name").unwrap_or_else(|| "Browser Extension".to_string());
        let expires_at = expiration_seconds(string_field(&body, "expiration").as_deref());
        let raw = make_key(app, &user.id, Some(device), expires_at).await?;
        let mut resp = json!({ "api_key": raw });
        if let Some(exp) = expires_at {
            resp["expires_at"] = Value::String(format_iso8601(exp));
        } else {
            resp["expires_at"] = Value::Null;
        }
        return Ok(ok_json(&resp));
    }

    let device = string_field(&body, "device").unwrap_or_else(|| "Browser Extension".to_string());
    let raw = make_key(app, &user.id, Some(device), None).await?;
    Ok(ok_json(&json!({
        "name": user.name.clone().unwrap_or_default(),
        "email": user.email,
        "api_key": raw,
    })))
}

/// addy.io POST /api/auth/logout: revoke the API key used for the request.
pub async fn addy_logout(req: &mut Request, app: &App) -> ApiResult<Response> {
    let token = auth::extraction_from_headers(req.headers())
        .ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
    let db = crate::db::db(app)?;
    let hash = alias_core::util::hash_api_key(&token);
    crate::db::api_keys::revoke_by_hash(&db, &hash)
        .await
        .map_err(ApiError::from)?;
    Ok(empty_response(204))
}

#[allow(dead_code)]
pub fn method_is_post(m: Method) -> bool {
    m == Method::Post
}

#[allow(dead_code)]
pub fn opt_string_or_null(v: &Value, key: &str) -> Value {
    match opt_string_field(v, key) {
        Some(Some(s)) => Value::String(s),
        _ => Value::Null,
    }
}
