pub mod addy;
pub mod auth_api;
pub mod simplelogin;
pub mod web;

use crate::config::App;
use crate::error::{empty_response, json_response, ApiError, ApiResult};
use alias_core::models::User;
use serde_json::Value;
use std::collections::HashMap;
use worker::{Method, Request, Response, Result};

pub const API_PATH_PREFIX: &str = "/api/";

pub fn add_cors(resp: &mut Response) {
    let headers = resp.headers_mut();
    let _ = headers.set("Access-Control-Allow-Origin", "*");
    let _ = headers.set(
        "Access-Control-Allow-Methods",
        "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    );
    let _ = headers.set(
        "Access-Control-Allow-Headers",
        "Authentication, Authorization, Content-Type, X-Requested-With, X-Requested-From, Accept",
    );
    let _ = headers.set("Access-Control-Max-Age", "86400");
}

pub fn preflight_response() -> Response {
    let mut resp = empty_response(204);
    add_cors(&mut resp);
    resp
}

pub async fn json_body(req: &mut Request) -> ApiResult<Value> {
    let text = req.text().await.map_err(ApiError::from)?;
    if text.trim().is_empty() {
        return Ok(serde_json::json!({}));
    }
    serde_json::from_str(&text).map_err(|_| ApiError::bad_request("Invalid JSON body"))
}

pub fn query_params(req: &Request) -> ApiResult<HashMap<String, String>> {
    let url = req.url().map_err(ApiError::from)?;
    Ok(url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect())
}

pub fn string_field(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

pub fn string_or_int_field(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| {
        x.as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| x.as_i64().map(|n| n.to_string()))
    })
}

pub fn opt_string_field(v: &Value, key: &str) -> Option<Option<String>> {
    match v.get(key) {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(s)) => Some(Some(s.clone())),
        _ => None,
    }
}

pub fn string_array_field(v: &Value, key: &str) -> Option<Vec<String>> {
    v.get(key).and_then(|x| x.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|item| {
                item.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| item.as_i64().map(|n| n.to_string()))
            })
            .collect()
    })
}

pub fn opt_bool_field(v: &Value, key: &str) -> Option<bool> {
    match v.get(key) {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::Number(n)) => Some(n.as_i64().unwrap_or(0) != 0),
        _ => None,
    }
}

pub async fn ensure_default_recipient(db: &worker::d1::D1Database, user: &User) -> Result<()> {
    let existing = crate::db::recipients::list_recipients(db, &user.id, true).await?;
    if existing.is_empty() && alias_core::email_rules::is_valid_email(&user.email) {
        crate::db::recipients::create_recipient(db, &user.id, &user.email, true, true).await?;
    }
    Ok(())
}

pub async fn usable_domains(
    app: &App,
    user_id: &str,
) -> ApiResult<Vec<alias_core::models::Domain>> {
    let db = crate::db::db(app)?;
    crate::db::domains::ensure_default_domain(&db, app.config.alias_domain.as_deref())
        .await
        .map_err(ApiError::from)?;
    crate::db::domains::list_domains_for_user(&db, user_id)
        .await
        .map_err(ApiError::from)
}

pub async fn route(mut req: Request, app: App) -> Result<Response> {
    let path = req.path();
    let method = req.method();
    let is_api = path.starts_with(API_PATH_PREFIX);

    if is_api && method == Method::Options {
        return Ok(preflight_response());
    }

    let mut resp = if is_api {
        match route_api(&mut req, &app, &path, method).await {
            Ok(r) => r,
            Err(err) => err.to_response(),
        }
    } else {
        match web::route(&mut req, &app).await {
            Ok(r) => r,
            Err(err) => err.to_response(),
        }
    };

    if is_api {
        add_cors(&mut resp);
    }
    Ok(resp)
}

async fn route_api(
    req: &mut Request,
    app: &App,
    path: &str,
    method: Method,
) -> ApiResult<Response> {
    if path == "/api/auth/login" && method == Method::Post {
        return auth_api::login(req, app).await;
    }
    if path == "/api/auth/mfa" && method == Method::Post {
        return auth_api::mfa(req, app).await;
    }
    if path == "/api/auth/logout" && method == Method::Post {
        return auth_api::addy_logout(req, app).await;
    }
    if path == "/api/v1/alias/options" && method == Method::Get {
        return simplelogin::route(req, app, path, method).await;
    }
    if path.starts_with("/api/v1/") || path == "/api/v1" {
        return addy::route(req, app, path, method).await;
    }
    simplelogin::route(req, app, path, method).await
}

pub fn ok_json(body: &Value) -> Response {
    json_response(200, body)
}

pub fn created_json(body: &Value) -> Response {
    json_response(201, body)
}
