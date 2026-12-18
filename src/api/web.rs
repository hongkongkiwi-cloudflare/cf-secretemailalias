use super::{ensure_default_recipient, json_body, json_response, query_params};
use crate::auth;
use crate::config::App;
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::ui;
use alias_core::alias_gen::{generate_local_part, AliasFormat};
use alias_core::email_rules::{is_valid_email, normalize_domain};
use alias_core::models::{User, WebSession};
use alias_core::util::now_secs;
use alias_core::webauthn;
use maud::html;
use serde_json::json;
use worker::{Method, Request, Response};

const SESSION_COOKIE: &str = "alias_session";

fn html_response(markup: maud::Html) -> Response {
    match Response::from_html(markup.into_string()) {
        Ok(resp) => {
            let mut resp = resp;
            let h = resp.headers_mut();
            let _ = h.set(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            );
            let _ = h.set("X-Content-Type-Options", "nosniff");
            let _ = h.set("X-Frame-Options", "DENY");
            let _ = h.set("Referrer-Policy", "same-origin");
            resp
        }
        Err(e) => {
            Response::error(e.to_string(), 500).unwrap_or_else(|_| Response::empty().unwrap())
        }
    }
}

fn redirect_to(location: &str) -> Response {
    let resp = Response::empty().unwrap_or_else(|_| Response::ok("").unwrap());
    let mut resp = resp.with_status(303);
    let _ = resp.headers_mut().set("Location", location);
    resp
}

fn redirect_msg(path: &str, msg: &str, ok: bool) -> Response {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("msg", msg);
    serializer.append_pair("kind", if ok { "ok" } else { "err" });
    let location = format!("{}?{}", path, serializer.finish());
    redirect_to(&location)
}

async fn form_pairs(req: &mut Request) -> ApiResult<Vec<(String, String)>> {
    let text = req.text().await.map_err(ApiError::from)?;
    Ok(url::form_urlencoded::parse(text.as_bytes())
        .into_owned()
        .collect())
}

fn form_get(pairs: &[(String, String)], key: &str) -> Option<String> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

fn form_all(pairs: &[(String, String)], key: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .collect()
}

fn form_has(pairs: &[(String, String)], key: &str) -> bool {
    pairs.iter().any(|(k, _)| k == key)
}

fn flash_from_query(req: &Request) -> Option<(String, bool)> {
    let q = query_params(req).ok()?;
    let msg = q.get("msg")?.clone();
    if msg.trim().is_empty() {
        return None;
    }
    let ok = q.get("kind").map(|k| k == "ok").unwrap_or(true);
    Some((msg, ok))
}

fn session_cookie_value(req: &Request) -> Option<String> {
    let cookie = req.headers().get("cookie").ok()??;
    cookie.split(';').find_map(|part| {
        part.trim()
            .strip_prefix(&format!("{}=", SESSION_COOKIE))
            .map(|v| v.to_string())
            .filter(|v| !v.is_empty())
    })
}

async fn current_session(req: &Request, app: &App) -> ApiResult<Option<(WebSession, User)>> {
    let Some(token) = session_cookie_value(req) else {
        return Ok(None);
    };
    let db = db::db(app)?;
    let hash = alias_core::util::sha256_hex(token.as_bytes());
    let Some(session) = db::sessions::find_session(&db, &hash, now_secs())
        .await
        .map_err(ApiError::from)?
    else {
        return Ok(None);
    };
    let Some(user) = db::users::find_user_by_id(&db, &session.user_id)
        .await
        .map_err(ApiError::from)?
    else {
        return Ok(None);
    };
    Ok(Some((session, user)))
}

fn set_session_cookie(resp: &mut Response, token: &str, app: &App) {
    let secure = if app.config.cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let _ = resp.headers_mut().set(
        "Set-Cookie",
        &format!(
            "{}={}; Path=/; HttpOnly; SameSite=Lax{}",
            SESSION_COOKIE, token, secure
        ),
    );
}

fn clear_session_cookie(resp: &mut Response, app: &App) {
    let secure = if app.config.cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let _ = resp.headers_mut().set(
        "Set-Cookie",
        &format!(
            "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
            SESSION_COOKIE, secure
        ),
    );
}

async fn start_session(app: &App, user_id: &str, redirect_path: &str) -> ApiResult<Response> {
    let db = db::db(app)?;
    let (token, hash, csrf) = auth::new_session_token();
    let expires_at = now_secs() + 7 * 86400;
    db::sessions::create_session(&db, user_id, &hash, &csrf, expires_at)
        .await
        .map_err(ApiError::from)?;
    let mut resp = redirect_to(redirect_path);
    set_session_cookie(&mut resp, &token, app);
    Ok(resp)
}

fn require_csrf(session: &WebSession, pairs: &[(String, String)]) -> ApiResult<()> {
    let token = form_get(pairs, "_csrf").unwrap_or_default();
    if token != session.csrf_token {
        return Err(ApiError::forbidden("Invalid or missing CSRF token"));
    }
    Ok(())
}

fn lctx<'a>(
    title: &'a str,
    active: &'a str,
    user: &'a User,
    session: &'a WebSession,
    app: &'a App,
    flash: Option<&'a (String, bool)>,
) -> ui::LayoutCtx<'a> {
    ui::LayoutCtx {
        title,
        user: Some(user),
        active,
        outbound: app.config.outbound_provider.as_str(),
        flash: flash.map(|(m, ok)| (m.as_str(), *ok)),
        csrf: &session.csrf_token,
    }
}

fn request_origin(req: &Request) -> String {
    let Ok(url) = req.url() else {
        return String::new();
    };
    let port = url.port().map(|p| format!(":{}", p)).unwrap_or_default();
    format!(
        "{}://{}{}",
        url.scheme(),
        url.host_str().unwrap_or("localhost"),
        port
    )
}

fn css_response() -> Response {
    let body = include_str!("../../static/app.css");
    let mut resp = Response::ok(body).unwrap_or_else(|_| Response::empty().unwrap());
    let _ = resp
        .headers_mut()
        .set("Content-Type", "text/css; charset=utf-8");
    let _ = resp
        .headers_mut()
        .set("Cache-Control", "public, max-age=3600");
    resp
}

fn js_response() -> Response {
    let body = include_str!("../../static/webauthn.js");
    let mut resp = Response::ok(body).unwrap_or_else(|_| Response::empty().unwrap());
    let _ = resp
        .headers_mut()
        .set("Content-Type", "application/javascript; charset=utf-8");
    let _ = resp
        .headers_mut()
        .set("Cache-Control", "public, max-age=3600");
    resp
}

fn request_rp(req: &Request) -> (String, String) {
    let rp_id = req
        .url()
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_else(|| "localhost".to_string());
    (rp_id, request_origin(req))
}

fn csrf_header_ok(req: &Request, session: &WebSession) -> bool {
    req.headers()
        .get("x-csrf-token")
        .ok()
        .flatten()
        .map(|v| v.trim() == session.csrf_token)
        .unwrap_or(false)
}

pub async fn route(req: &mut Request, app: &App) -> ApiResult<Response> {
    let path = req.path();
    let method = req.method();

    if path == "/assets/app.css" && method == Method::Get {
        return Ok(css_response());
    }
    if path == "/assets/webauthn.js" && method == Method::Get {
        return Ok(js_response());
    }
    if path == "/healthz" && method == Method::Get {
        return Ok(json_response(
            200,
            &json!({
                "status": "ok",
                "outbound_provider": app.config.outbound_provider.as_str(),
                "outbound_capable": app.config.outbound_capable(),
                "r2_available": app.config.r2_available,
                "registration_open": app.config.registration_open,
            }),
        ));
    }

    if path == "/auth/api_to_cookie" && method == Method::Get {
        return api_to_cookie(req, app).await;
    }
    if path == "/login/passkey/options" && method == Method::Post {
        return passkey_login_options(req, app).await;
    }
    if path == "/login/passkey/verify" && method == Method::Post {
        return passkey_login_verify(req, app).await;
    }
    if path == "/verify" && method == Method::Get {
        return verify_email(req, app).await;
    }
    if path == "/forgot" {
        return match &method {
            Method::Get => forgot_get(req, app).await,
            Method::Post => forgot_post(req, app).await,
            _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
        };
    }
    if path == "/reset" {
        return match &method {
            Method::Get => reset_get(req, app).await,
            Method::Post => reset_post(req, app).await,
            _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
        };
    }
    if path == "/login" {
        return match &method {
            Method::Get => login_get(req, app).await,
            Method::Post => login_post(req, app).await,
            _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
        };
    }
    if path == "/logout" {
        return logout(req, app).await;
    }
    if path == "/setup" {
        return match &method {
            Method::Get => setup_get(req, app).await,
            Method::Post => setup_post(req, app).await,
            _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
        };
    }
    if path == "/register" || path == "/auth/register" {
        return match &method {
            Method::Get => register_get(req, app).await,
            Method::Post => register_post(req, app).await,
            _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
        };
    }
    if path == "/dashboard/api_key" {
        return Ok(redirect_to("/api-keys"));
    }
    if path == "/dashboard/setup_done" {
        return Ok(redirect_to("/"));
    }
    if path == "/dashboard/pricing" && method == Method::Get {
        let markup = ui::simple_page(
            "Pricing",
            "Self-hosted",
            html! { p { "This is your own self-hosted instance — unlimited aliases, no payment required." } },
        );
        return Ok(html_response(markup));
    }

    if path == "/" && method == Method::Get {
        return dashboard(req, app).await;
    }
    if path == "/aliases" && method == Method::Get {
        return aliases_list(req, app).await;
    }
    if path == "/aliases/create" && method == Method::Post {
        return aliases_create(req, app).await;
    }
    if let Some(rest) = path.strip_prefix("/aliases/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 1 && method == Method::Get {
            return alias_detail(req, app, parts[0]).await;
        }
        if parts.len() == 2 && method == Method::Post {
            return match parts[1] {
                "update" => alias_update(req, app, parts[0]).await,
                "delete" => alias_delete(req, app, parts[0]).await,
                "toggle" => alias_toggle(req, app, parts[0]).await,
                "restore" => alias_restore(req, app, parts[0]).await,
                "send" => alias_send(req, app, parts[0]).await,
                _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
        if parts.len() == 3
            && parts[1] == "contacts"
            && parts[2] == "create"
            && method == Method::Post
        {
            return alias_contact_create(req, app, parts[0]).await;
        }
    }
    if path == "/recipients" && method == Method::Get {
        return recipients_list(req, app).await;
    }
    if path == "/recipients/create" && method == Method::Post {
        return recipient_create(req, app).await;
    }
    if let Some(rest) = path.strip_prefix("/recipients/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && parts[1] == "pgp" {
            return match &method {
                Method::Get => recipient_pgp_get(req, app, parts[0]).await,
                Method::Post => recipient_pgp_post(req, app, parts[0]).await,
                _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
        if parts.len() == 2 && method == Method::Post {
            return match parts[1] {
                "default" => recipient_action(req, app, parts[0], "default").await,
                "toggle" => recipient_action(req, app, parts[0], "toggle").await,
                "toggle-verified" => recipient_action(req, app, parts[0], "toggle-verified").await,
                "delete" => recipient_action(req, app, parts[0], "delete").await,
                _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
    }
    if let Some(rest) = path.strip_prefix("/contacts/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && parts[1] == "pgp" {
            return match &method {
                Method::Get => contact_pgp_get(req, app, parts[0]).await,
                Method::Post => contact_pgp_post(req, app, parts[0]).await,
                _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
        if parts.len() == 2 && method == Method::Post {
            return match parts[1] {
                "toggle" => contact_toggle(req, app, parts[0]).await,
                "delete" => contact_delete(req, app, parts[0]).await,
                _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
    }
    if path == "/labels" && method == Method::Get {
        return labels_get(req, app).await;
    }
    if path == "/labels/create" && method == Method::Post {
        return label_create(req, app).await;
    }
    if let Some(rest) = path.strip_prefix("/labels/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && method == Method::Post {
            return match parts[1] {
                "update" => label_update(req, app, parts[0]).await,
                "delete" => label_delete(req, app, parts[0]).await,
                _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
    }
    if path == "/blocklist" && method == Method::Get {
        return blocklist_get(req, app).await;
    }
    if path == "/blocklist/create" && method == Method::Post {
        return blocklist_create(req, app).await;
    }
    if let Some(rest) = path.strip_prefix("/blocklist/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && parts[1] == "delete" && method == Method::Post {
            return blocklist_delete(req, app, parts[0]).await;
        }
    }
    if path == "/domains" && method == Method::Get {
        return domains_list(req, app).await;
    }
    if path == "/domains/create" && method == Method::Post {
        return domain_create(req, app).await;
    }
    if let Some(rest) = path.strip_prefix("/domains/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && method == Method::Post {
            return match parts[1] {
                "update" => domain_update(req, app, parts[0]).await,
                "delete" => domain_delete(req, app, parts[0]).await,
                "onboard" => domain_onboard(req, app, parts[0]).await,
                "check-dns" => domain_check_dns(req, app, parts[0]).await,
                _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
    }
    if path == "/api-keys" && method == Method::Get {
        return api_keys_get(req, app).await;
    }
    if path == "/api-keys/create" && method == Method::Post {
        return api_keys_create(req, app).await;
    }
    if let Some(rest) = path.strip_prefix("/api-keys/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && parts[1] == "revoke" && method == Method::Post {
            return api_key_revoke(req, app, parts[0]).await;
        }
    }
    if path == "/users" && method == Method::Get {
        return users_get(req, app).await;
    }
    if path == "/users/create" && method == Method::Post {
        return users_create(req, app).await;
    }
    if let Some(rest) = path.strip_prefix("/users/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && method == Method::Post {
            return match parts[1] {
                "admin" => users_toggle_admin(req, app, parts[0]).await,
                "reset" => users_reset_password(req, app, parts[0]).await,
                _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
    }
    if path == "/account/passkeys/register/options" && method == Method::Post {
        return passkey_register_options(req, app).await;
    }
    if path == "/account/passkeys/register/verify" && method == Method::Post {
        return passkey_register_verify(req, app).await;
    }
    if let Some(rest) = path.strip_prefix("/account/passkeys/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && parts[1] == "delete" && method == Method::Post {
            return passkey_delete(req, app, parts[0]).await;
        }
    }
    if path == "/account/verify/resend" && method == Method::Post {
        return resend_verification(req, app).await;
    }
    if path == "/account/mfa/setup" && method == Method::Post {
        return mfa_setup(req, app).await;
    }
    if path == "/account/mfa/enable" && method == Method::Post {
        return mfa_enable(req, app).await;
    }
    if path == "/account/mfa/disable" && method == Method::Post {
        return mfa_disable(req, app).await;
    }
    if path == "/account" {
        return match &method {
            Method::Get => account_get(req, app).await,
            Method::Post => account_post(req, app).await,
            _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
        };
    }
    if path == "/settings" {
        return match &method {
            Method::Get => settings_get(req, app).await,
            Method::Post => settings_post(req, app).await,
            _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
        };
    }
    if path == "/inbox" && method == Method::Get {
        return inbox_get(req, app).await;
    }
    if path == "/inbox/clear" && method == Method::Post {
        return inbox_clear(req, app).await;
    }
    if let Some(rest) = path.strip_prefix("/inbox/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 1 && method == Method::Get {
            return inbox_detail(req, app, parts[0]).await;
        }
        if parts.len() == 2 {
            return match (parts[1], &method) {
                ("html", Method::Get) => inbox_html(req, app, parts[0]).await,
                ("raw", Method::Get) => inbox_raw(req, app, parts[0]).await,
                ("delete", Method::Post) => inbox_delete(req, app, parts[0]).await,
                _ => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
        if parts.len() == 3 && parts[1] == "attachment" && method == Method::Get {
            return match parts[2].parse::<usize>() {
                Ok(idx) => inbox_attachment(req, app, parts[0], idx).await,
                Err(_) => Ok(html_response(ui::error_page("Not found", "Unknown route"))),
            };
        }
    }
    if path == "/messages" && method == Method::Get {
        return messages_get(req, app).await;
    }

    Ok(html_response(ui::error_page("Not found", "Unknown route")))
}

async fn api_to_cookie(req: &Request, app: &App) -> ApiResult<Response> {
    let q = query_params(req)?;
    let token = q.get("token").cloned().unwrap_or_default();
    let next = q.get("next").cloned().unwrap_or_else(|| "/".to_string());
    let now = now_secs();
    let user_id = alias_core::signing::verify_mfa(&app.config.app_secret, &token, now)
        .map_err(|_| ApiError::unauthorized("Invalid or expired token"))?;
    let db = db::db(app)?;
    let user = db::users::find_user_by_id(&db, &user_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::unauthorized("Invalid or expired token"))?;
    let safe_next = if next.starts_with('/') && !next.starts_with("//") {
        next.as_str()
    } else {
        "/"
    };
    start_session(app, &user.id, safe_next).await
}

async fn login_get(req: &Request, app: &App) -> ApiResult<Response> {
    let db = db::db(app)?;
    if db::users::count_users(&db).await.map_err(ApiError::from)? == 0 {
        return Ok(redirect_to("/setup"));
    }
    if current_session(req, app).await?.is_some() {
        return Ok(redirect_to("/"));
    }
    let flash = flash_from_query(req);
    Ok(html_response(ui::login_page_with_flash(
        flash.as_ref().map(|(m, ok)| (m.as_str(), *ok)),
    )))
}

const WEB_LOGIN_LIMIT: i64 = 8;
const WEB_LOGIN_WINDOW: i64 = 900;

fn web_login_key(req: &Request, login: &str) -> String {
    let ip = req
        .headers()
        .get("CF-Connecting-IP")
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".to_string());
    format!(
        "web-login:{}:{}",
        ip.trim(),
        login.trim().to_ascii_lowercase()
    )
}

async fn login_post(req: &mut Request, app: &App) -> ApiResult<Response> {
    let pairs = form_pairs(req).await?;
    let login = form_get(&pairs, "login").unwrap_or_default();
    let password = form_get(&pairs, "password").unwrap_or_default();
    let otp = form_get(&pairs, "otp").unwrap_or_default();
    let db = db::db(app)?;
    let now = now_secs();
    let rate_key = web_login_key(req, &login);
    if db::ratelimit::peek(&db, &rate_key, now, WEB_LOGIN_WINDOW)
        .await
        .map_err(ApiError::from)?
        >= WEB_LOGIN_LIMIT
    {
        return Ok(html_response(ui::login_page(Some(
            "Too many failed login attempts. Try again later.",
        ))));
    }
    let fail = |msg: &'static str| async {
        let db = db::db(app)?;
        let _ = db::ratelimit::hit(&db, &rate_key, now, WEB_LOGIN_WINDOW).await;
        Ok(html_response(ui::login_page(Some(msg))))
    };
    let user = db::users::find_user_by_username_or_email(&db, &login)
        .await
        .map_err(ApiError::from)?;
    let Some(user) = user else {
        return fail("Invalid email/username or password.").await;
    };
    let Some(hash) = user.password_hash.as_deref() else {
        return fail("This account has no password. Ask an administrator to reset it.").await;
    };
    if !auth::verify_password(hash, &password) {
        return fail("Invalid email/username or password.").await;
    }
    if user.totp_enabled {
        let secret = user.totp_secret.as_deref().unwrap_or("");
        if !alias_core::totp::verify(secret, &otp, now) {
            return fail("Invalid or missing authenticator code.").await;
        }
    }
    let _ = db::ratelimit::reset(&db, &rate_key).await;
    start_session(app, &user.id, "/").await
}

async fn logout(req: &mut Request, app: &App) -> ApiResult<Response> {
    if let Some(token) = session_cookie_value(req) {
        let db = db::db(app)?;
        let hash = alias_core::util::sha256_hex(token.as_bytes());
        let _ = db::sessions::delete_session(&db, &hash).await;
    }
    let mut resp = redirect_to("/login");
    clear_session_cookie(&mut resp, app);
    Ok(resp)
}

async fn setup_get(req: &Request, app: &App) -> ApiResult<Response> {
    let db = db::db(app)?;
    let count = db::users::count_users(&db).await.map_err(ApiError::from)?;
    if count > 0 {
        if current_session(req, app).await?.is_some() {
            return Ok(redirect_to("/"));
        }
        return Ok(html_response(ui::setup_page(true, true, None)));
    }
    Ok(html_response(ui::setup_page(false, false, None)))
}

async fn setup_post(req: &mut Request, app: &App) -> ApiResult<Response> {
    let pairs = form_pairs(req).await?;
    let db = db::db(app)?;
    let count = db::users::count_users(&db).await.map_err(ApiError::from)?;
    if count > 0 {
        let expected = app
            .env
            .secret("BOOTSTRAP_TOKEN")
            .ok()
            .map(|s| s.to_string())
            .or_else(|| app.env.var("BOOTSTRAP_TOKEN").ok().map(|v| v.to_string()))
            .unwrap_or_default();
        let supplied = form_get(&pairs, "bootstrap_token").unwrap_or_default();
        if expected.is_empty() || supplied != expected {
            return Ok(html_response(ui::setup_page(
                true,
                true,
                Some("Invalid bootstrap token."),
            )));
        }
    }
    let email = form_get(&pairs, "email").unwrap_or_default();
    let password = form_get(&pairs, "password").unwrap_or_default();
    let username = form_get(&pairs, "username").filter(|s| !s.trim().is_empty());
    let name = form_get(&pairs, "name").filter(|s| !s.trim().is_empty());
    if !is_valid_email(&email) {
        return Ok(html_response(ui::setup_page(
            count > 0,
            count > 0,
            Some("A valid email address is required."),
        )));
    }
    if password.len() < 8 {
        return Ok(html_response(ui::setup_page(
            count > 0,
            count > 0,
            Some("Password must be at least 8 characters."),
        )));
    }
    let (hash, algo) =
        auth::hash_password(&password, app.config.password_hasher).map_err(ApiError::internal)?;
    let user = db::users::create_user(
        &db,
        db::users::NewUser {
            email: &email,
            username: username.as_deref(),
            name: name.as_deref(),
            password_hash: Some(&hash),
            password_algo: Some(&algo),
            is_admin: true,
        },
    )
    .await?;
    let _ = ensure_default_recipient(&db, &user).await;
    let _ = db::domains::ensure_default_domain(&db, app.config.alias_domain.as_deref()).await;
    if count == 0 {
        start_session(app, &user.id, "/").await
    } else {
        Ok(redirect_msg("/users", "Administrator created", true))
    }
}

async fn dashboard(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let _ = ensure_default_recipient(&db, &user).await;
    let _ = db::domains::ensure_default_domain(&db, app.config.alias_domain.as_deref()).await;
    let stats = db::aliases::stats_for_user(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    let recipients = db::recipients::list_recipients(&db, &user.id, false).await?;
    let domains = db::domains::list_domains_for_user(&db, &user.id).await?;
    let flash = flash_from_query(req);
    let ctx = lctx(
        "Dashboard",
        "dashboard",
        &user,
        &session,
        app,
        flash.as_ref(),
    );
    let view = ui::DashboardView {
        stats: &stats,
        aliases: stats.nb_alias,
        recipients: recipients.len() as i64,
        domains: &domains,
        provider: app.config.outbound_provider.as_str(),
        outbound_capable: app.config.outbound_capable(),
        has_send_email: app.config.has_send_email_binding,
        alias_domain: app.config.alias_domain.as_deref(),
    };
    Ok(html_response(ui::dashboard_page(&ctx, &view)))
}

async fn aliases_list(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let q = query_params(req)?;
    let search = q.get("q").cloned().unwrap_or_default().trim().to_string();
    let page: i64 = q
        .get("page")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        .max(0);
    let params = db::aliases::AliasListParams {
        user_id: user.id.clone(),
        deleted: "without".into(),
        active: String::new(),
        pinned: String::new(),
        search: search.clone(),
        domain: String::new(),
        sort_col: "sl_default".into(),
        sort_dir: "DESC".into(),
        limit: 20,
        offset: (page * 20) as i32,
    };
    let result = db::aliases::list_aliases(&db, &params)
        .await
        .map_err(ApiError::from)?;
    let domains = db::domains::list_domains_for_user(&db, &user.id).await?;
    let recipients = db::recipients::list_recipients(&db, &user.id, false).await?;
    let flash = flash_from_query(req);
    let ctx = lctx("Aliases", "aliases", &user, &session, app, flash.as_ref());
    Ok(html_response(ui::aliases_page(
        &ctx,
        &result.aliases,
        &domains,
        &recipients,
        &search,
        page,
        result.total,
    )))
}

async fn aliases_create(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let mode = form_get(&pairs, "mode").unwrap_or_else(|| "uuid".into());
    let prefix = form_get(&pairs, "prefix").unwrap_or_default();
    let domain_name = form_get(&pairs, "domain").unwrap_or_default();
    let note = form_get(&pairs, "note").filter(|s| !s.trim().is_empty());
    let from_name = form_get(&pairs, "from_name").filter(|s| !s.trim().is_empty());

    let domains = db::domains::list_domains_for_user(&db, &user.id).await?;
    let Some(domain) = domains
        .iter()
        .find(|d| d.name == normalize_domain(&domain_name))
    else {
        return Ok(redirect_msg("/aliases", "Unknown domain", false));
    };
    let format = AliasFormat::parse(&mode).unwrap_or(AliasFormat::Uuid);
    let _ = ensure_default_recipient(&db, &user).await;
    let recipient_ids: Vec<String> = db::recipients::default_recipient(&db, &user.id)
        .await?
        .map(|r| vec![r.id])
        .unwrap_or_default();
    if recipient_ids.is_empty() {
        return Ok(redirect_msg("/aliases", "Add a recipient first", false));
    }
    let attempts = if format == AliasFormat::Custom { 1 } else { 8 };
    let custom = if format == AliasFormat::Custom {
        Some(prefix.clone())
    } else {
        None
    };
    for _ in 0..attempts {
        let local = match generate_local_part(format, custom.as_deref()) {
            Ok(l) => l,
            Err(e) => return Ok(redirect_msg("/aliases", &e, false)),
        };
        let attempt = db::aliases::create_alias(
            &db,
            db::aliases::NewAlias {
                user_id: &user.id,
                local_part: &local,
                domain: &domain.name,
                note: note.as_deref(),
                description: None,
                from_name: from_name.as_deref(),
                hostname: None,
                recipient_ids: &recipient_ids,
                label_ids: &[],
            },
        )
        .await;
        match attempt {
            Ok(alias) => {
                return Ok(redirect_msg(
                    &format!("/aliases/{}", alias.id),
                    "Alias created",
                    true,
                ))
            }
            Err(err) if err.status == 409 => continue,
            Err(err) => return Ok(redirect_msg("/aliases", &err.message, false)),
        }
    }
    Ok(redirect_msg(
        "/aliases",
        "Could not generate a unique alias",
        false,
    ))
}

async fn alias_detail(req: &Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let Some(alias) = db::aliases::get_alias_hydrated(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
    else {
        return Ok(html_response(ui::error_page(
            "Not found",
            "Alias not found",
        )));
    };
    let recipients = db::recipients::list_recipients(&db, &user.id, false).await?;
    let labels = db::labels::list_labels(&db, &user.id).await?;
    let contacts = db::contacts::list_contacts(&db, &alias.id, 100, 0).await?;
    let activities = db::activities::list_activities(&db, &alias.id, 50, 0).await?;
    let flash = flash_from_query(req);
    let ctx = lctx("Alias", "aliases", &user, &session, app, flash.as_ref());
    Ok(html_response(ui::alias_detail_page(
        &ctx,
        &alias,
        &recipients,
        &labels,
        &contacts,
        &activities,
    )))
}

async fn alias_update(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(mut alias) = db::aliases::get_alias_for_user(&db, &user.id, id).await? else {
        return Ok(redirect_msg("/aliases", "Alias not found", false));
    };
    alias.note = form_get(&pairs, "note").filter(|s| !s.trim().is_empty());
    alias.description = form_get(&pairs, "description").filter(|s| !s.trim().is_empty());
    alias.from_name = form_get(&pairs, "from_name").filter(|s| !s.trim().is_empty());
    alias.enabled = form_has(&pairs, "enabled");
    alias.pinned = form_has(&pairs, "pinned");
    alias.disable_pgp = Some(form_has(&pairs, "disable_pgp"));
    alias.updated_at = now_secs();
    db::aliases::update_alias(&db, &alias).await?;

    let recipient_ids = form_all(&pairs, "recipient_ids");
    if !recipient_ids.is_empty() {
        for rid in &recipient_ids {
            if db::recipients::get_recipient(&db, &user.id, rid)
                .await?
                .is_none()
            {
                return Ok(redirect_msg(
                    &format!("/aliases/{}", id),
                    "Invalid recipient selected",
                    false,
                ));
            }
        }
        db::aliases::set_alias_recipients(&db, &alias.id, &recipient_ids).await?;
    }
    let all_labels = db::labels::list_labels(&db, &user.id).await?;
    if !all_labels.is_empty() {
        let label_ids = form_all(&pairs, "label_ids");
        db::aliases::set_alias_labels(&db, &alias.id, &label_ids).await?;
    }
    Ok(redirect_msg(&format!("/aliases/{}", id), "Saved", true))
}

async fn alias_delete(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    if let Some(alias) = db::aliases::get_alias_for_user(&db, &user.id, id).await? {
        db::aliases::soft_delete_alias(&db, &alias.id, &user.id).await?;
    }
    Ok(redirect_msg("/aliases", "Alias deleted", true))
}

async fn alias_toggle(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    if let Some(alias) = db::aliases::get_alias_for_user(&db, &user.id, id).await? {
        db::aliases::set_enabled(&db, &alias.id, &user.id, !alias.enabled).await?;
    }
    Ok(redirect_msg("/aliases", "Alias updated", true))
}

async fn alias_restore(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    if let Some(alias) = db::aliases::get_alias_for_user(&db, &user.id, id).await? {
        db::aliases::restore_alias(&db, &alias.id, &user.id).await?;
    }
    Ok(redirect_msg(
        &format!("/aliases/{}", id),
        "Alias restored",
        true,
    ))
}

async fn recipients_list(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let recipients = db::recipients::list_recipients(&db, &user.id, true).await?;
    let mut counts = Vec::with_capacity(recipients.len());
    for r in &recipients {
        let n = db::recipients::count_aliases_for_recipient(&db, &r.id)
            .await
            .unwrap_or(0);
        counts.push((r.id.clone(), n));
    }
    let flash = flash_from_query(req);
    let ctx = lctx(
        "Recipients",
        "recipients",
        &user,
        &session,
        app,
        flash.as_ref(),
    );
    Ok(html_response(ui::recipients_page(
        &ctx,
        &recipients,
        &counts,
    )))
}

async fn recipient_create(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let email = form_get(&pairs, "email")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !is_valid_email(&email) {
        return Ok(redirect_msg("/recipients", "Invalid email address", false));
    }
    let make_default = form_has(&pairs, "make_default");
    let db = db::db(app)?;
    match db::recipients::create_recipient(&db, &user.id, &email, make_default, true).await {
        Ok(_) => Ok(redirect_msg("/recipients", "Recipient added", true)),
        Err(e) if e.to_string().contains("UNIQUE") => Ok(redirect_msg(
            "/recipients",
            "Recipient already exists",
            false,
        )),
        Err(e) => Err(ApiError::from(e)),
    }
}

async fn recipient_action(
    req: &mut Request,
    app: &App,
    id: &str,
    action: &str,
) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(recipient) = db::recipients::get_recipient(&db, &user.id, id).await? else {
        return Ok(redirect_msg("/recipients", "Recipient not found", false));
    };
    match action {
        "default" => {
            db::recipients::set_default_recipient(&db, &user.id, &recipient.id).await?;
        }
        "toggle" => {
            db::recipients::set_recipient_flags(
                &db,
                &user.id,
                &recipient.id,
                !recipient.active,
                recipient.can_reply_send,
                recipient.is_verified,
            )
            .await?;
        }
        "toggle-verified" => {
            db::recipients::set_recipient_flags(
                &db,
                &user.id,
                &recipient.id,
                recipient.active,
                recipient.can_reply_send,
                !recipient.is_verified,
            )
            .await?;
        }
        "delete" => {
            if recipient.is_default {
                return Ok(redirect_msg(
                    "/recipients",
                    "Cannot delete the default recipient",
                    false,
                ));
            }
            db::recipients::delete_recipient(&db, &user.id, &recipient.id, None).await?;
        }
        _ => {}
    }
    Ok(redirect_msg("/recipients", "Recipient updated", true))
}

async fn domains_list(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let _ = db::domains::ensure_default_domain(&db, app.config.alias_domain.as_deref()).await;
    let domains = if user.is_admin {
        db::domains::list_all_domains(&db).await?
    } else {
        db::domains::list_domains_for_user(&db, &user.id).await?
    };
    let flash = flash_from_query(req);
    let ctx = lctx("Domains", "domains", &user, &session, app, flash.as_ref());
    let cf_onboard_available =
        app.config.cloudflare_api_token.is_some() && app.config.cloudflare_account_id.is_some();
    Ok(html_response(ui::domains_page(
        &ctx,
        &domains,
        user.is_admin,
        cf_onboard_available,
    )))
}

async fn domain_create(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let name = normalize_domain(&form_get(&pairs, "name").unwrap_or_default());
    if name.is_empty() || !is_valid_email(&format!("a@{}", name)) {
        return Ok(redirect_msg("/domains", "Invalid domain name", false));
    }
    let is_shared = user.is_admin && form_has(&pairs, "is_shared");
    let auto_create = form_has(&pairs, "auto_create");
    let catch_all = form_has(&pairs, "catch_all");
    let db = db::db(app)?;
    let owner = if is_shared {
        None
    } else {
        Some(user.id.as_str())
    };
    match db::domains::create_domain(&db, &name, owner, is_shared, auto_create, catch_all).await {
        Ok(_) => Ok(redirect_msg("/domains", "Domain added", true)),
        Err(e) if e.to_string().contains("UNIQUE") => {
            Ok(redirect_msg("/domains", "Domain already exists", false))
        }
        Err(e) => Err(ApiError::from(e)),
    }
}

async fn load_domain_for_edit(
    db: &worker::d1::D1Database,
    user: &User,
    id: &str,
) -> ApiResult<Option<alias_core::models::Domain>> {
    let Some(domain) = db::domains::find_domain_by_id(db, id).await? else {
        return Ok(None);
    };
    if !user.is_admin && domain.owner_user_id.as_deref() != Some(user.id.as_str()) {
        return Ok(None);
    }
    Ok(Some(domain))
}

async fn domain_update(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(mut domain) = load_domain_for_edit(&db, &user, id).await? else {
        return Ok(redirect_msg("/domains", "Domain not found", false));
    };
    match form_get(&pairs, "preset").as_deref() {
        Some("toggle_auto") => domain.auto_create = !domain.auto_create,
        Some("toggle_sending") => domain.sending_verified = !domain.sending_verified,
        Some("toggle_shared") => {
            if !user.is_admin {
                return Ok(redirect_msg(
                    "/domains",
                    "Only administrators can change sharing",
                    false,
                ));
            }
            domain.is_shared = !domain.is_shared;
        }
        _ => {}
    }
    db::domains::save_domain(&db, &domain).await?;
    Ok(redirect_msg("/domains", "Domain updated", true))
}

async fn domain_onboard(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    if !user.is_admin {
        return Ok(redirect_msg(
            "/domains",
            "Only administrators can onboard Cloudflare zones",
            false,
        ));
    }
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(mut domain) = db::domains::find_domain_by_id(&db, id).await? else {
        return Ok(redirect_msg("/domains", "Domain not found", false));
    };
    match crate::cloudflare::onboard_domain(app, &domain.name).await {
        Ok(outcome) => {
            domain.cloudflare_zone_id = Some(outcome.zone_id.clone());
            if outcome.routing_enabled {
                domain.routing_enabled = true;
                domain.is_verified = true;
            }
            let _ = db::domains::save_domain(&db, &domain).await;
            if outcome.routing_enabled && outcome.catch_all_worker {
                Ok(redirect_msg(
                    "/domains",
                    &format!(
                        "Cloudflare onboarding complete for {} (zone {})",
                        domain.name, outcome.zone_id
                    ),
                    true,
                ))
            } else {
                let ns = if outcome.name_servers.is_empty() {
                    "the nameservers shown in Cloudflare".to_string()
                } else {
                    outcome.name_servers.join(", ")
                };
                Ok(redirect_msg(
                    "/domains",
                    &format!(
                        "Zone {} is {} — update the domain's nameservers to {} then run onboarding again",
                        domain.name, outcome.status, ns
                    ),
                    false,
                ))
            }
        }
        Err(err) => Ok(redirect_msg("/domains", &err, false)),
    }
}

async fn domain_delete(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    if load_domain_for_edit(&db, &user, id).await?.is_none() {
        return Ok(redirect_msg("/domains", "Domain not found", false));
    }
    db::domains::delete_domain(&db, id).await?;
    Ok(redirect_msg("/domains", "Domain deleted", true))
}

async fn api_keys_get(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let keys = db::api_keys::list_api_keys(&db, &user.id).await?;
    let origin = request_origin(req);
    let flash = flash_from_query(req);
    let ctx = lctx("API Keys", "api-keys", &user, &session, app, flash.as_ref());
    Ok(html_response(ui::api_keys_page(&ctx, &keys, None, &origin)))
}

async fn api_keys_create(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let name = form_get(&pairs, "name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Web UI key".to_string());
    let db = db::db(app)?;
    let (raw, hash, prefix) = auth::generate_api_key();
    db::api_keys::create_api_key(&db, &user.id, Some(&name), &hash, &prefix, None).await?;
    let keys = db::api_keys::list_api_keys(&db, &user.id).await?;
    let origin = request_origin(req);
    let ctx = lctx("API Keys", "api-keys", &user, &session, app, None);
    Ok(html_response(ui::api_keys_page(
        &ctx,
        &keys,
        Some(&raw),
        &origin,
    )))
}

async fn api_key_revoke(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let _ = db::api_keys::revoke_api_key(&db, &user.id, id).await?;
    Ok(redirect_msg("/api-keys", "API key revoked", true))
}

async fn users_get(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    if !user.is_admin {
        return Ok(html_response(ui::error_page(
            "Forbidden",
            "Administrator access is required.",
        )));
    }
    let db = db::db(app)?;
    let users = db::users::list_users(&db).await?;
    let flash = flash_from_query(req);
    let ctx = lctx("Users", "users", &user, &session, app, flash.as_ref());
    Ok(html_response(ui::users_page(&ctx, &users)))
}

async fn users_create(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    if !user.is_admin {
        return Err(ApiError::forbidden("Administrator access is required"));
    }
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let email = form_get(&pairs, "email")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let password = form_get(&pairs, "password").unwrap_or_default();
    if !is_valid_email(&email) {
        return Ok(redirect_msg("/users", "Invalid email address", false));
    }
    if password.len() < 8 {
        return Ok(redirect_msg(
            "/users",
            "Password must be at least 8 characters",
            false,
        ));
    }
    let username = form_get(&pairs, "username").filter(|s| !s.trim().is_empty());
    let name = form_get(&pairs, "name").filter(|s| !s.trim().is_empty());
    let is_admin = form_has(&pairs, "is_admin");
    let (hash, algo) =
        auth::hash_password(&password, app.config.password_hasher).map_err(ApiError::internal)?;
    let db = db::db(app)?;
    let created = db::users::create_user(
        &db,
        db::users::NewUser {
            email: &email,
            username: username.as_deref(),
            name: name.as_deref(),
            password_hash: Some(&hash),
            password_algo: Some(&algo),
            is_admin,
        },
    )
    .await;
    match created {
        Ok(u) => {
            let _ = ensure_default_recipient(&db, &u).await;
            Ok(redirect_msg("/users", "User created", true))
        }
        Err(err) => Ok(redirect_msg("/users", &err.message, false)),
    }
}

async fn users_toggle_admin(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    if !user.is_admin {
        return Err(ApiError::forbidden("Administrator access is required"));
    }
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    if let Some(target) = db::users::find_user_by_id(&db, id).await? {
        if target.id == user.id {
            return Ok(redirect_msg(
                "/users",
                "You cannot change your own admin flag",
                false,
            ));
        }
        db::users::set_admin(&db, &target.id, !target.is_admin).await?;
    }
    Ok(redirect_msg("/users", "User updated", true))
}

async fn users_reset_password(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    if !user.is_admin {
        return Err(ApiError::forbidden("Administrator access is required"));
    }
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let password = form_get(&pairs, "password").unwrap_or_default();
    if password.len() < 8 {
        return Ok(redirect_msg(
            "/users",
            "Password must be at least 8 characters",
            false,
        ));
    }
    let db = db::db(app)?;
    let Some(target) = db::users::find_user_by_id(&db, id).await? else {
        return Ok(redirect_msg("/users", "User not found", false));
    };
    let (hash, algo) =
        auth::hash_password(&password, app.config.password_hasher).map_err(ApiError::internal)?;
    db::users::update_password(&db, &target.id, &hash, &algo).await?;
    Ok(redirect_msg("/users", "Password updated", true))
}

async fn account_get(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let passkeys = db::passkeys::list_passkeys(&db, &user.id).await?;
    let flash = flash_from_query(req);
    let ctx = lctx("Account", "account", &user, &session, app, flash.as_ref());
    Ok(html_response(ui::account_page(
        &ctx, &user, &passkeys, None,
    )))
}

async fn account_post(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let name = form_get(&pairs, "name").filter(|s| !s.trim().is_empty());
    let username = form_get(&pairs, "username").filter(|s| !s.trim().is_empty());
    let current_password = form_get(&pairs, "current_password").unwrap_or_default();
    let new_password = form_get(&pairs, "new_password").unwrap_or_default();
    if !new_password.is_empty() {
        let ok = user
            .password_hash
            .as_deref()
            .map(|h| auth::verify_password(h, &current_password))
            .unwrap_or(false);
        if !ok {
            let passkeys = db::passkeys::list_passkeys(&db, &user.id).await?;
            let ctx = lctx("Account", "account", &user, &session, app, None);
            return Ok(html_response(ui::account_page(
                &ctx,
                &user,
                &passkeys,
                Some("Current password is incorrect."),
            )));
        }
        if new_password.len() < 8 {
            let passkeys = db::passkeys::list_passkeys(&db, &user.id).await?;
            let ctx = lctx("Account", "account", &user, &session, app, None);
            return Ok(html_response(ui::account_page(
                &ctx,
                &user,
                &passkeys,
                Some("New password must be at least 8 characters."),
            )));
        }
        let (hash, algo) = auth::hash_password(&new_password, app.config.password_hasher)
            .map_err(ApiError::internal)?;
        db::users::update_password(&db, &user.id, &hash, &algo).await?;
    }
    db::users::update_profile(&db, &user.id, name.as_deref(), username.as_deref()).await?;
    Ok(redirect_msg("/account", "Account updated", true))
}

async fn settings_get(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let settings = db::users::get_settings(&db, &user.id).await?;
    let domains = db::domains::list_domains_for_user(&db, &user.id).await?;
    let flash = flash_from_query(req);
    let ctx = lctx("Settings", "settings", &user, &session, app, flash.as_ref());
    let hasher = match app.config.password_hasher {
        crate::config::PasswordHasherKind::Argon2id => "argon2id",
        crate::config::PasswordHasherKind::Pbkdf2 => "pbkdf2",
    };
    Ok(html_response(ui::settings_page(
        &ctx,
        &settings,
        &domains,
        app.config.outbound_provider.as_str(),
        app.config.outbound_capable(),
        app.config.has_send_email_binding,
        hasher,
        app.config.r2_available,
    )))
}

async fn settings_post(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let mut settings = db::users::get_settings(&db, &user.id).await?;
    if let Some(gen) = form_get(&pairs, "alias_generator") {
        if matches!(
            gen.as_str(),
            "uuid" | "word" | "random_characters" | "random_words" | "random_noun"
        ) {
            settings.alias_generator = gen;
        }
    }
    if let Some(fmt) = form_get(&pairs, "sender_format") {
        if matches!(
            fmt.as_str(),
            "AT" | "A" | "NAME_ONLY" | "AT_ONLY" | "NO_NAME"
        ) {
            settings.sender_format = fmt;
        }
    }
    match form_get(&pairs, "default_domain_id") {
        Some(v) if !v.trim().is_empty() => {
            if let Some(domain) = db::domains::find_domain_by_id(&db, v.trim()).await? {
                settings.default_domain_id = Some(domain.id);
            }
        }
        Some(_) => settings.default_domain_id = None,
        None => {}
    }
    if form_has(&pairs, "archive_form") || form_has(&pairs, "archive_enabled") {
        settings.archive_enabled = form_has(&pairs, "archive_enabled");
        if let Some(days) =
            form_get(&pairs, "archive_retention_days").and_then(|v| v.trim().parse::<i64>().ok())
        {
            settings.archive_retention_days = days.clamp(1, 3650);
        }
    }
    db::users::save_settings(&db, &settings).await?;
    Ok(redirect_msg("/settings", "Settings saved", true))
}

async fn messages_get(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let activities = db::activities::list_recent_for_user(&db, &user.id, 100).await?;
    let flash = flash_from_query(req);
    let ctx = lctx("Messages", "messages", &user, &session, app, flash.as_ref());
    Ok(html_response(ui::messages_page(&ctx, &activities)))
}

fn with_header(mut resp: Response, name: &str, value: &str) -> Response {
    let _ = resp.headers_mut().set(name, value);
    resp
}

fn inbox_html_headers(resp: Response) -> Response {
    let resp = with_header(resp, "Content-Type", "text/html; charset=utf-8");
    let resp = with_header(resp, "X-Content-Type-Options", "nosniff");
    let resp = with_header(resp, "Referrer-Policy", "no-referrer");
    with_header(
        resp,
        "Content-Security-Policy",
        "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
    )
}

fn html_escape_basic(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn register_get(req: &Request, app: &App) -> ApiResult<Response> {
    let db = db::db(app)?;
    let count = db::users::count_users(&db).await.map_err(ApiError::from)?;
    if count == 0 {
        return Ok(redirect_to("/setup"));
    }
    if current_session(req, app).await?.is_some() {
        return Ok(redirect_to("/"));
    }
    if !app.config.registration_open {
        let markup = ui::simple_page(
            "Register",
            "Registration closed",
            html! {
                p { "This is a self-hosted alias server. Accounts are created by the administrator in the web UI." }
                p { "If you are an administrator, open " a href="/login" { "/login" } " and add users under " a href="/users" { "Users" } "." }
                p { "Browser extensions can sign in with an API key generated from " a href="/api-keys" { "API Keys" } " after signing in." }
            },
        );
        return Ok(html_response(markup));
    }
    Ok(html_response(ui::register_page(None)))
}

async fn register_post(req: &mut Request, app: &App) -> ApiResult<Response> {
    if !app.config.registration_open {
        return Ok(html_response(ui::error_page(
            "Registration closed",
            "Self-registration is disabled on this instance.",
        )));
    }
    let pairs = form_pairs(req).await?;
    let email = form_get(&pairs, "email")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let password = form_get(&pairs, "password").unwrap_or_default();
    if !is_valid_email(&email) {
        return Ok(html_response(ui::register_page(Some(
            "A valid email address is required.",
        ))));
    }
    if password.len() < 8 {
        return Ok(html_response(ui::register_page(Some(
            "Password must be at least 8 characters.",
        ))));
    }
    let name = form_get(&pairs, "name").filter(|s| !s.trim().is_empty());
    let db = db::db(app)?;
    let (hash, algo) =
        auth::hash_password(&password, app.config.password_hasher).map_err(ApiError::internal)?;
    let created = db::users::create_user(
        &db,
        db::users::NewUser {
            email: &email,
            username: None,
            name: name.as_deref(),
            password_hash: Some(&hash),
            password_algo: Some(&algo),
            is_admin: false,
        },
    )
    .await;
    match created {
        Ok(user) => {
            let _ = ensure_default_recipient(&db, &user).await;
            let _ = send_verification_email(req, app, &db, &user).await;
            start_session(app, &user.id, "/").await
        }
        Err(err) if err.status == 409 => Ok(html_response(ui::register_page(Some(
            "An account with that email already exists.",
        )))),
        Err(err) => Err(err),
    }
}

async fn inbox_get(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let q = query_params(req)?;
    let search = q.get("q").cloned().unwrap_or_default().trim().to_string();
    let settings = db::users::get_settings(&db, &user.id).await?;
    let messages = db::archive::list_archived_filtered(&db, &user.id, &search, 100, 0).await?;
    let (count, total_bytes) = db::archive::stats_for_user(&db, &user.id).await?;
    let flash = flash_from_query(req);
    let ctx = lctx("Inbox", "inbox", &user, &session, app, flash.as_ref());
    Ok(html_response(ui::inbox_page(
        &ctx,
        &settings,
        &messages,
        &search,
        app.config.r2_available,
        count,
        total_bytes,
    )))
}

async fn inbox_detail(req: &Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let Some(msg) = db::archive::get_archived_for_user(&db, &user.id, id).await? else {
        return Ok(html_response(ui::error_page(
            "Not found",
            "Message not found",
        )));
    };
    let raw = crate::archive::load_raw(app, &msg).await;
    let parsed = raw
        .as_deref()
        .and_then(alias_core::email_parse::parse_email);
    let flash = flash_from_query(req);
    let ctx = lctx("Message", "inbox", &user, &session, app, flash.as_ref());
    Ok(html_response(ui::inbox_detail_page(
        &ctx,
        &msg,
        parsed.as_ref(),
        raw.is_some(),
    )))
}

async fn inbox_html(req: &Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((_session, user)) = current_session(req, app).await? else {
        return Ok(html_response(ui::error_page(
            "Unauthorized",
            "Sign in required",
        )));
    };
    let db = db::db(app)?;
    let Some(msg) = db::archive::get_archived_for_user(&db, &user.id, id).await? else {
        return Ok(html_response(ui::error_page(
            "Not found",
            "Message not found",
        )));
    };
    let Some(raw) = crate::archive::load_raw(app, &msg).await else {
        return Ok(html_response(ui::error_page(
            "Unavailable",
            "Archived message content is no longer available.",
        )));
    };
    let Some(parsed) = alias_core::email_parse::parse_email(&raw) else {
        return Ok(html_response(ui::error_page(
            "Unavailable",
            "Archived message could not be parsed.",
        )));
    };
    let body = match parsed.html {
        Some(html) => format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><base target=\"_blank\"></head><body>{}</body></html>",
            html
        ),
        None => format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"></head><body><pre style=\"white-space:pre-wrap\">{}</pre></body></html>",
            html_escape_basic(parsed.text.as_deref().unwrap_or(""))
        ),
    };
    let resp = Response::from_html(body)
        .map_err(ApiError::from)
        .map(inbox_html_headers)?;
    Ok(resp)
}

async fn inbox_raw(req: &Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((_session, user)) = current_session(req, app).await? else {
        return Ok(html_response(ui::error_page(
            "Unauthorized",
            "Sign in required",
        )));
    };
    let db = db::db(app)?;
    let Some(msg) = db::archive::get_archived_for_user(&db, &user.id, id).await? else {
        return Ok(html_response(ui::error_page(
            "Not found",
            "Message not found",
        )));
    };
    let Some(raw) = crate::archive::load_raw(app, &msg).await else {
        return Ok(html_response(ui::error_page(
            "Unavailable",
            "Archived message content is no longer available.",
        )));
    };
    let resp = Response::from_bytes(raw)
        .map_err(ApiError::from)
        .map(|r| with_header(r, "Content-Type", "message/rfc822"))?;
    let resp = with_header(
        resp,
        "Content-Disposition",
        "attachment; filename=\"message.eml\"",
    );
    Ok(with_header(resp, "X-Content-Type-Options", "nosniff"))
}

async fn inbox_attachment(req: &Request, app: &App, id: &str, idx: usize) -> ApiResult<Response> {
    let Some((_session, user)) = current_session(req, app).await? else {
        return Ok(html_response(ui::error_page(
            "Unauthorized",
            "Sign in required",
        )));
    };
    let db = db::db(app)?;
    let Some(msg) = db::archive::get_archived_for_user(&db, &user.id, id).await? else {
        return Ok(html_response(ui::error_page(
            "Not found",
            "Message not found",
        )));
    };
    let Some(raw) = crate::archive::load_raw(app, &msg).await else {
        return Ok(html_response(ui::error_page(
            "Unavailable",
            "Archived message content is no longer available.",
        )));
    };
    let Some(parsed) = alias_core::email_parse::parse_email(&raw) else {
        return Ok(html_response(ui::error_page(
            "Unavailable",
            "Archived message could not be parsed.",
        )));
    };
    let Some(att) = parsed.attachments.get(idx) else {
        return Ok(html_response(ui::error_page(
            "Not found",
            "Attachment not found",
        )));
    };
    let safe_name: String = att
        .filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe_name = if safe_name.trim().is_empty() {
        "attachment".to_string()
    } else {
        safe_name.trim().to_string()
    };
    let content_type = if att.content_type.trim().is_empty() {
        "application/octet-stream".to_string()
    } else {
        att.content_type.clone()
    };
    let resp = Response::from_bytes(att.data.clone())
        .map_err(ApiError::from)
        .map(|r| with_header(r, "Content-Type", &content_type))?;
    let resp = with_header(
        resp,
        "Content-Disposition",
        &format!("attachment; filename=\"{}\"", safe_name),
    );
    Ok(with_header(resp, "X-Content-Type-Options", "nosniff"))
}

async fn inbox_delete(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    if let Some(msg) = db::archive::get_archived_for_user(&db, &user.id, id).await? {
        crate::archive::delete_keys(app, std::slice::from_ref(&msg.r2_key)).await;
        db::archive::delete_archived(&db, &user.id, id).await?;
    }
    Ok(redirect_msg("/inbox", "Message deleted", true))
}

async fn inbox_clear(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let keys = db::archive::delete_all_for_user(&db, &user.id).await?;
    if !keys.is_empty() {
        crate::archive::delete_keys(app, &keys).await;
    }
    Ok(redirect_msg("/inbox", "Inbox cleared", true))
}

async fn recipient_pgp_get(req: &Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let Some(recipient) = db::recipients::get_recipient(&db, &user.id, id).await? else {
        return Ok(html_response(ui::error_page(
            "Not found",
            "Recipient not found",
        )));
    };
    let ctx = lctx("PGP key", "recipients", &user, &session, app, None);
    Ok(html_response(ui::pgp_key_page(&ctx, &recipient, None)))
}

async fn recipient_pgp_post(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(recipient) = db::recipients::get_recipient(&db, &user.id, id).await? else {
        return Ok(redirect_msg("/recipients", "Recipient not found", false));
    };
    if form_has(&pairs, "remove") {
        db::recipients::set_recipient_pgp(&db, &user.id, &recipient.id, None, None).await?;
        return Ok(redirect_msg("/recipients", "PGP key removed", true));
    }
    let raw_key = form_get(&pairs, "pgp_public_key").unwrap_or_default();
    let key = raw_key.trim();
    if key.is_empty() {
        db::recipients::set_recipient_pgp(&db, &user.id, &recipient.id, None, None).await?;
        return Ok(redirect_msg("/recipients", "PGP key removed", true));
    }
    if key.len() > 65536 {
        let ctx = lctx("PGP key", "recipients", &user, &session, app, None);
        return Ok(html_response(ui::pgp_key_page(
            &ctx,
            &recipient,
            Some("PGP key is too large (max 64 KiB)."),
        )));
    }
    match alias_core::pgp::validate_public_key(key) {
        Ok(fingerprint) => {
            db::recipients::set_recipient_pgp(
                &db,
                &user.id,
                &recipient.id,
                Some(key),
                Some(&fingerprint),
            )
            .await?;
            Ok(redirect_msg("/recipients", "PGP key saved", true))
        }
        Err(err) => {
            let ctx = lctx("PGP key", "recipients", &user, &session, app, None);
            Ok(html_response(ui::pgp_key_page(
                &ctx,
                &recipient,
                Some(&err),
            )))
        }
    }
}

async fn contact_pgp_get(req: &Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let Some(contact) = db::contacts::get_contact_for_user(&db, &user.id, id).await? else {
        return Ok(html_response(ui::error_page(
            "Not found",
            "Contact not found",
        )));
    };
    let ctx = lctx("Contact PGP", "aliases", &user, &session, app, None);
    Ok(html_response(ui::contact_pgp_page(
        &ctx, &contact, None, None,
    )))
}

async fn contact_pgp_post(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(contact) = db::contacts::get_contact_for_user(&db, &user.id, id).await? else {
        return Ok(redirect_msg("/aliases", "Contact not found", false));
    };
    let back = format!("/aliases/{}", contact.alias_id);
    if form_has(&pairs, "remove") {
        db::contacts::set_contact_pgp(&db, &user.id, &contact.id, None, None).await?;
        return Ok(redirect_msg(&back, "Contact PGP key removed", true));
    }
    let raw_key = form_get(&pairs, "pgp_public_key").unwrap_or_default();
    let key = raw_key.trim();
    if key.is_empty() {
        db::contacts::set_contact_pgp(&db, &user.id, &contact.id, None, None).await?;
        return Ok(redirect_msg(&back, "Contact PGP key removed", true));
    }
    if key.len() > 65536 {
        let ctx = lctx("Contact PGP", "aliases", &user, &session, app, None);
        return Ok(html_response(ui::contact_pgp_page(
            &ctx,
            &contact,
            None,
            Some("PGP key is too large (max 64 KiB)."),
        )));
    }
    match alias_core::pgp::validate_public_key(key) {
        Ok(fingerprint) => {
            db::contacts::set_contact_pgp(
                &db,
                &user.id,
                &contact.id,
                Some(key),
                Some(&fingerprint),
            )
            .await?;
            Ok(redirect_msg(&back, "Contact PGP key saved", true))
        }
        Err(err) => {
            let ctx = lctx("Contact PGP", "aliases", &user, &session, app, None);
            Ok(html_response(ui::contact_pgp_page(
                &ctx,
                &contact,
                None,
                Some(&err),
            )))
        }
    }
}

async fn mfa_setup(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    if user.totp_enabled {
        return Ok(redirect_msg(
            "/account",
            "Two-factor authentication is already enabled",
            false,
        ));
    }
    let db = db::db(app)?;
    let secret = alias_core::totp::generate_secret();
    db::users::set_totp(&db, &user.id, Some(&secret), false).await?;
    let uri = alias_core::totp::otpauth_uri("cf-secretemailalias", &user.email, &secret);
    let ctx = lctx("Two-factor", "account", &user, &session, app, None);
    Ok(html_response(ui::mfa_setup_page(&ctx, &secret, &uri, None)))
}

async fn mfa_enable(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(fresh) = db::users::find_user_by_id(&db, &user.id).await? else {
        return Ok(redirect_to("/login"));
    };
    let Some(secret) = fresh.totp_secret.clone() else {
        return Ok(redirect_msg("/account", "Start 2FA setup first", false));
    };
    let code = form_get(&pairs, "code").unwrap_or_default();
    if !alias_core::totp::verify(&secret, &code, now_secs()) {
        let uri = alias_core::totp::otpauth_uri("cf-secretemailalias", &fresh.email, &secret);
        let ctx = lctx("Two-factor", "account", &fresh, &session, app, None);
        return Ok(html_response(ui::mfa_setup_page(
            &ctx,
            &secret,
            &uri,
            Some("Invalid code. Check your authenticator app and try again."),
        )));
    }
    db::users::set_totp(&db, &fresh.id, Some(&secret), true).await?;
    Ok(redirect_msg(
        "/account",
        "Two-factor authentication enabled",
        true,
    ))
}

async fn mfa_disable(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(fresh) = db::users::find_user_by_id(&db, &user.id).await? else {
        return Ok(redirect_to("/login"));
    };
    if !fresh.totp_enabled {
        return Ok(redirect_msg(
            "/account",
            "Two-factor authentication is not enabled",
            false,
        ));
    }
    let code = form_get(&pairs, "code").unwrap_or_default();
    let password = form_get(&pairs, "current_password").unwrap_or_default();
    let code_ok = fresh
        .totp_secret
        .as_deref()
        .map(|s| alias_core::totp::verify(s, &code, now_secs()))
        .unwrap_or(false);
    let password_ok = fresh
        .password_hash
        .as_deref()
        .map(|h| auth::verify_password(h, &password))
        .unwrap_or(false);
    if !code_ok && !password_ok {
        return Ok(redirect_msg(
            "/account",
            "Enter a valid authenticator code or current password",
            false,
        ));
    }
    db::users::set_totp(&db, &fresh.id, None, false).await?;
    Ok(redirect_msg(
        "/account",
        "Two-factor authentication disabled",
        true,
    ))
}

// ---- Passkeys (WebAuthn) ----

async fn passkey_login_options(req: &mut Request, app: &App) -> ApiResult<Response> {
    let db = db::db(app)?;
    let challenge = webauthn::generate_challenge();
    db::passkeys::create_challenge(&db, None, "login", &challenge, now_secs() + 300).await?;
    let (rp_id, _origin) = request_rp(req);
    Ok(json_response(
        200,
        &webauthn::assertion_options(&rp_id, &challenge),
    ))
}

fn challenge_from_client_data(client_data_b64: &str) -> ApiResult<String> {
    let bytes = webauthn::b64url_decode(client_data_b64)
        .map_err(|e| ApiError::bad_request(format!("Invalid clientDataJSON: {}", e)))?;
    let data: webauthn::ClientData = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::bad_request("Invalid clientDataJSON"))?;
    Ok(data.challenge.trim_end_matches('=').to_string())
}

async fn passkey_login_verify(req: &mut Request, app: &App) -> ApiResult<Response> {
    let body = json_body(req).await?;
    let id = super::string_field(&body, "id")
        .ok_or_else(|| ApiError::bad_request("credential id required"))?;
    let response = body
        .get("response")
        .ok_or_else(|| ApiError::bad_request("response required"))?;
    let client_data = super::string_field(response, "clientDataJSON")
        .ok_or_else(|| ApiError::bad_request("clientDataJSON required"))?;
    let auth_data = super::string_field(response, "authenticatorData")
        .ok_or_else(|| ApiError::bad_request("authenticatorData required"))?;
    let signature = super::string_field(response, "signature")
        .ok_or_else(|| ApiError::bad_request("signature required"))?;
    let challenge = challenge_from_client_data(&client_data)?;
    let db = db::db(app)?;
    let now = now_secs();
    if !db::passkeys::take_challenge(&db, None, "login", &challenge, now).await? {
        return Err(ApiError::bad_request("Challenge expired or unknown"));
    }
    let credential_id = webauthn::b64url_decode(&id)
        .map(|b| webauthn::b64url_encode(&b))
        .unwrap_or(id);
    let Some(pk) = db::passkeys::get_passkey_by_credential(&db, &credential_id).await? else {
        return Err(ApiError::unauthorized("Unknown passkey"));
    };
    let stored = webauthn::StoredPasskey {
        credential_id: pk.credential_id.clone(),
        alg: pk.alg,
        public_key: webauthn::b64url_decode(&pk.public_key)
            .map_err(|_| ApiError::internal("Invalid stored passkey key"))?,
        sign_count: pk.sign_count as u32,
    };
    let (rp_id, origin) = request_rp(req);
    let verified = webauthn::verify_assertion(
        &rp_id,
        &origin,
        &challenge,
        &stored,
        &credential_id,
        &client_data,
        &auth_data,
        &signature,
    )
    .map_err(ApiError::bad_request)?;
    db::passkeys::update_passkey_use(
        &db,
        &pk.credential_id,
        verified.sign_count,
        verified.backed_up,
        now,
    )
    .await?;
    let user = db::users::find_user_by_id(&db, &pk.user_id)
        .await?
        .ok_or_else(|| ApiError::unauthorized("User not found"))?;
    let (token, hash, csrf) = auth::new_session_token();
    db::sessions::create_session(&db, &user.id, &hash, &csrf, now + 7 * 86400).await?;
    let mut resp = json_response(200, &json!({ "ok": true, "redirect": "/" }));
    let secure = if app.config.cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let _ = resp.headers_mut().set(
        "Set-Cookie",
        &format!(
            "alias_session={}; Path=/; HttpOnly; SameSite=Lax{}",
            token, secure
        ),
    );
    Ok(resp)
}

async fn passkey_register_options(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Err(ApiError::unauthorized("Sign in required"));
    };
    if !csrf_header_ok(req, &session) {
        return Err(ApiError::forbidden("Invalid CSRF token"));
    }
    let db = db::db(app)?;
    let challenge = webauthn::generate_challenge();
    db::passkeys::create_challenge(
        &db,
        Some(&user.id),
        "register",
        &challenge,
        now_secs() + 300,
    )
    .await?;
    let existing = db::passkeys::list_passkeys(&db, &user.id).await?;
    let exclude: Vec<String> = existing.into_iter().map(|p| p.credential_id).collect();
    let (rp_id, _origin) = request_rp(req);
    let user_name = user.username.clone().unwrap_or_else(|| user.email.clone());
    let display_name = user
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| user.email.clone());
    let opts = webauthn::registration_options(
        &rp_id,
        "cf-secretemailalias",
        &user.id,
        &user_name,
        &display_name,
        &challenge,
        &exclude,
    );
    Ok(json_response(200, &opts))
}

async fn passkey_register_verify(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Err(ApiError::unauthorized("Sign in required"));
    };
    if !csrf_header_ok(req, &session) {
        return Err(ApiError::forbidden("Invalid CSRF token"));
    }
    let body = json_body(req).await?;
    let id = super::string_field(&body, "id")
        .ok_or_else(|| ApiError::bad_request("credential id required"))?;
    let response = body
        .get("response")
        .ok_or_else(|| ApiError::bad_request("response required"))?;
    let client_data = super::string_field(response, "clientDataJSON")
        .ok_or_else(|| ApiError::bad_request("clientDataJSON required"))?;
    let attestation = super::string_field(response, "attestationObject")
        .ok_or_else(|| ApiError::bad_request("attestationObject required"))?;
    let name = super::string_field(&body, "name").unwrap_or_else(|| "Passkey".to_string());
    let transports = super::string_field(&body, "transports");
    let challenge = challenge_from_client_data(&client_data)?;
    let db = db::db(app)?;
    let now = now_secs();
    if !db::passkeys::take_challenge(&db, Some(&user.id), "register", &challenge, now).await? {
        return Err(ApiError::bad_request("Challenge expired or unknown"));
    }
    let (rp_id, origin) = request_rp(req);
    let reg = webauthn::verify_registration(
        &rp_id,
        &origin,
        &challenge,
        &id,
        &client_data,
        &attestation,
        transports.clone(),
        Some(name),
    )
    .map_err(ApiError::bad_request)?;
    let public_key_b64 = webauthn::b64url_encode(&reg.public_key);
    db::passkeys::create_passkey(
        &db,
        &user.id,
        &reg.credential_id,
        reg.name.as_deref(),
        reg.alg,
        &public_key_b64,
        reg.sign_count,
        reg.aaguid.as_deref(),
        reg.transports.as_deref(),
        reg.backed_up,
    )
    .await
    .map_err(|e| {
        if e.to_string().contains("UNIQUE") {
            ApiError::conflict("This passkey is already registered")
        } else {
            ApiError::from(e)
        }
    })?;
    Ok(json_response(200, &json!({ "ok": true })))
}

async fn passkey_delete(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let _ = db::passkeys::delete_passkey(&db, &user.id, id).await?;
    Ok(redirect_msg("/account", "Passkey removed", true))
}

// ---- Password reset ----

async fn forgot_get(_req: &Request, _app: &App) -> ApiResult<Response> {
    Ok(html_response(ui::forgot_page(None)))
}

async fn forgot_post(req: &mut Request, app: &App) -> ApiResult<Response> {
    let pairs = form_pairs(req).await?;
    let email = form_get(&pairs, "email")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !is_valid_email(&email) {
        return Ok(html_response(ui::forgot_page(Some(
            "Enter a valid email address.",
        ))));
    }
    if !app.config.outbound_capable() {
        return Ok(html_response(ui::forgot_page(Some(
            "Password reset via email requires an outbound email provider.",
        ))));
    }
    let db = db::db(app)?;
    if let Some(user) = db::users::find_user_by_email(&db, &email).await? {
        let token = alias_core::util::random_urlsafe_token(32);
        let hash = alias_core::util::sha256_hex(token.as_bytes());
        db::passkeys::create_password_reset(&db, &user.id, &hash, now_secs() + 3600).await?;
        let link = format!("{}/reset?token={}", request_origin(req), token);
        let domain = match app.config.alias_domain.as_deref() {
            Some(d) => d.to_string(),
            None => db::domains::list_all_domains(&db)
                .await?
                .into_iter()
                .find(|d| d.is_shared)
                .map(|d| d.name)
                .unwrap_or_default(),
        };
        if !domain.is_empty() {
            let mail = alias_core::email_rewrite::OutboundMail {
                from_email: format!("no-reply@{}", domain),
                from_name: Some("cf-secretemailalias".to_string()),
                to: user.email.clone(),
                reply_to: None,
                subject: "Reset your cf-secretemailalias password".to_string(),
                text: Some(format!(
                    "Use this link within one hour to reset your password:\n\n{}\n",
                    link
                )),
                html: None,
                attachments: vec![],
                in_reply_to: None,
            };
            if let Err(err) = crate::email::send::send_outbound(app, &mail).await {
                worker::console_log!("password reset email failed: {}", err);
            }
        }
    }
    Ok(html_response(ui::simple_page(
        "Password reset",
        "Check your email",
        maud::html! {
            p { "If an account exists for that address, a password reset link has been sent." }
            p { a href="/login" { "Back to sign in" } }
        },
    )))
}

async fn reset_get(req: &Request, _app: &App) -> ApiResult<Response> {
    let q = query_params(req)?;
    let token = q.get("token").cloned().unwrap_or_default();
    if token.trim().is_empty() {
        return Ok(html_response(ui::error_page(
            "Invalid link",
            "Missing reset token.",
        )));
    }
    Ok(html_response(ui::reset_page(&token, None)))
}

async fn reset_post(req: &mut Request, app: &App) -> ApiResult<Response> {
    let pairs = form_pairs(req).await?;
    let token = form_get(&pairs, "token").unwrap_or_default();
    let password = form_get(&pairs, "password").unwrap_or_default();
    if password.len() < 8 {
        return Ok(html_response(ui::reset_page(
            &token,
            Some("Password must be at least 8 characters."),
        )));
    }
    let db = db::db(app)?;
    let hash = alias_core::util::sha256_hex(token.as_bytes());
    let Some(user_id) = db::passkeys::consume_password_reset(&db, &hash, now_secs()).await? else {
        return Ok(html_response(ui::reset_page(
            &token,
            Some("The reset link is invalid or has expired."),
        )));
    };
    let (pw_hash, algo) =
        auth::hash_password(&password, app.config.password_hasher).map_err(ApiError::internal)?;
    db::users::update_password(&db, &user_id, &pw_hash, &algo).await?;
    db::sessions::delete_user_sessions(&db, &user_id).await?;
    Ok(redirect_msg(
        "/login",
        "Password updated — you can sign in now",
        true,
    ))
}

// ---- UI parity: labels, blocklist, contacts, send-from ----

async fn labels_get(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let labels = db::labels::list_labels(&db, &user.id).await?;
    let flash = flash_from_query(req);
    let ctx = lctx("Labels", "labels", &user, &session, app, flash.as_ref());
    Ok(html_response(ui::labels_page(&ctx, &labels)))
}

async fn label_create(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let name = form_get(&pairs, "name")
        .unwrap_or_default()
        .trim()
        .to_string();
    if name.is_empty() {
        return Ok(redirect_msg("/labels", "Label name is required", false));
    }
    let colour = form_get(&pairs, "colour").unwrap_or_else(|| "#6b7280".to_string());
    let db = db::db(app)?;
    match db::labels::create_label(&db, &user.id, &name, &colour).await {
        Ok(_) => Ok(redirect_msg("/labels", "Label created", true)),
        Err(e) if e.to_string().contains("UNIQUE") => Ok(redirect_msg(
            "/labels",
            "A label with that name already exists",
            false,
        )),
        Err(e) => Err(ApiError::from(e)),
    }
}

async fn label_update(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let name = form_get(&pairs, "name").filter(|s| !s.trim().is_empty());
    let colour = form_get(&pairs, "colour").filter(|s| !s.trim().is_empty());
    let db = db::db(app)?;
    let _ = db::labels::update_label(&db, &user.id, id, name.as_deref(), colour.as_deref()).await?;
    Ok(redirect_msg("/labels", "Label updated", true))
}

async fn label_delete(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let _ = db::labels::delete_label(&db, &user.id, id).await?;
    Ok(redirect_msg("/labels", "Label deleted", true))
}

async fn blocklist_get(req: &Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let db = db::db(app)?;
    let rules = db::blocklist::list_all_for_user(&db, &user.id).await?;
    let flash = flash_from_query(req);
    let ctx = lctx(
        "Blocklist",
        "blocklist",
        &user,
        &session,
        app,
        flash.as_ref(),
    );
    Ok(html_response(ui::blocklist_page(&ctx, &rules)))
}

async fn blocklist_create(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let rule_type = form_get(&pairs, "type").unwrap_or_default();
    let value = form_get(&pairs, "value")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !matches!(rule_type.as_str(), "email" | "domain") || value.is_empty() {
        return Ok(redirect_msg(
            "/blocklist",
            "Enter an email or domain value",
            false,
        ));
    }
    let db = db::db(app)?;
    let _ = db::blocklist::create_rule(&db, &user.id, &rule_type, &value).await?;
    Ok(redirect_msg("/blocklist", "Blocklist rule added", true))
}

async fn blocklist_delete(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let _ = db::blocklist::delete_rule(&db, &user.id, id).await?;
    Ok(redirect_msg("/blocklist", "Blocklist rule removed", true))
}

async fn alias_contact_create(req: &mut Request, app: &App, alias_id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(alias) = db::aliases::get_alias_for_user(&db, &user.id, alias_id).await? else {
        return Ok(redirect_msg("/aliases", "Alias not found", false));
    };
    let raw = form_get(&pairs, "contact").unwrap_or_default();
    let Some((name, email)) = alias_core::email_rules::parse_contact(&raw) else {
        return Ok(redirect_msg(
            &format!("/aliases/{}", alias_id),
            "Enter a valid contact email",
            false,
        ));
    };
    let _ = db::contacts::create_contact(&db, &alias.id, &user.id, &email, name.as_deref()).await?;
    Ok(redirect_msg(
        &format!("/aliases/{}", alias_id),
        "Contact added",
        true,
    ))
}

async fn contact_toggle(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(contact) = db::contacts::get_contact_for_user(&db, &user.id, id).await? else {
        return Ok(redirect_msg("/aliases", "Contact not found", false));
    };
    db::contacts::set_block_forward(&db, &user.id, &contact.id, !contact.block_forward).await?;
    Ok(redirect_msg(
        &format!("/aliases/{}", contact.alias_id),
        "Contact updated",
        true,
    ))
}

async fn contact_delete(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(contact) = db::contacts::get_contact_for_user(&db, &user.id, id).await? else {
        return Ok(redirect_msg("/aliases", "Contact not found", false));
    };
    let alias_id = contact.alias_id.clone();
    db::contacts::delete_contact(&db, &user.id, &contact.id).await?;
    Ok(redirect_msg(
        &format!("/aliases/{}", alias_id),
        "Contact deleted",
        true,
    ))
}

async fn alias_send(req: &mut Request, app: &App, alias_id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let back = format!("/aliases/{}", alias_id);
    if !app.config.outbound_capable() {
        return Ok(redirect_msg(
            &back,
            "Outbound sending is not configured",
            false,
        ));
    }
    let db = db::db(app)?;
    let Some(alias) = db::aliases::get_alias_for_user(&db, &user.id, alias_id).await? else {
        return Ok(redirect_msg("/aliases", "Alias not found", false));
    };
    let to = form_get(&pairs, "to")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let subject = form_get(&pairs, "subject").unwrap_or_default();
    let message = form_get(&pairs, "message").unwrap_or_default();
    if !is_valid_email(&to) {
        return Ok(redirect_msg(&back, "Enter a valid recipient email", false));
    }
    let (contact, _) = db::contacts::create_contact(&db, &alias.id, &user.id, &to, None).await?;
    let reverse =
        alias_core::email_rules::reply_address(&contact.reverse_alias_token, &alias.domain);
    let mail = alias_core::email_rewrite::OutboundMail {
        from_email: alias.email.clone(),
        from_name: alias.from_name.clone(),
        to: to.clone(),
        reply_to: Some(reverse.clone()),
        subject: subject.clone(),
        text: Some(message.clone()),
        html: None,
        attachments: vec![],
        in_reply_to: None,
    };
    let now = now_secs();
    let pgp_key = if alias.disable_pgp.unwrap_or(false) {
        None
    } else {
        contact
            .pgp_public_key
            .clone()
            .filter(|k| !k.trim().is_empty())
    };
    let send_result = if pgp_key.is_some() {
        let msg_id = format!(
            "{}.{}@{}",
            now,
            alias_core::util::random_alphanumeric(8),
            alias.domain
        );
        match alias_core::email_rewrite::build_pgp_mime(
            &mail,
            pgp_key.as_deref().unwrap_or(""),
            now,
            &msg_id,
        ) {
            Ok(raw) => {
                crate::email::send::send_outbound_raw(app, &mail.from_email, &mail.to, &raw).await
            }
            Err(err) => Err(err),
        }
    } else {
        crate::email::send::send_outbound(app, &mail).await
    };
    match send_result {
        Ok(_) => {
            db::aliases::record_sent(&db, &alias.id, now).await?;
            db::contacts::update_last_sent(&db, &contact.id, now).await?;
            db::activities::insert_activity(
                &db,
                Some(&alias.id),
                Some(&contact.id),
                "send",
                &alias.email,
                &to,
                Some(&reverse),
                now,
            )
            .await?;
            if let Ok(settings) = db::users::get_settings(&db, &user.id).await {
                if settings.archive_enabled {
                    let msg_id = format!("send-{}@{}", now, alias.domain);
                    if let Ok(raw) = alias_core::email_rewrite::build_raw_mime(&mail, now, &msg_id)
                    {
                        crate::archive::maybe_archive(
                            app,
                            &settings,
                            crate::archive::ArchivePayload {
                                user_id: &user.id,
                                alias_id: Some(&alias.id),
                                alias_email: &alias.email,
                                direction: "out",
                                action: "send",
                                sender: &alias.email,
                                recipient: &to,
                                subject: Some(&subject),
                                message_id: Some(&msg_id),
                                raw: raw.as_bytes(),
                                has_attachments: false,
                            },
                        )
                        .await;
                    }
                }
            }
            Ok(redirect_msg(&back, "Email sent from alias", true))
        }
        Err(err) => {
            worker::console_log!("send-from-alias failed: {}", err);
            Ok(redirect_msg(&back, &format!("Send failed: {}", err), false))
        }
    }
}

async fn send_verification_email(
    req: &Request,
    app: &App,
    db: &worker::d1::D1Database,
    user: &User,
) -> ApiResult<bool> {
    if !app.config.outbound_capable() || user.email_verified {
        return Ok(false);
    }
    let domain = match app.config.alias_domain.as_deref() {
        Some(d) => d.to_string(),
        None => db::domains::list_all_domains(db)
            .await?
            .into_iter()
            .find(|d| d.is_shared)
            .map(|d| d.name)
            .unwrap_or_default(),
    };
    if domain.is_empty() {
        return Ok(false);
    }
    let token = alias_core::util::random_urlsafe_token(32);
    let hash = alias_core::util::sha256_hex(token.as_bytes());
    db::passkeys::create_email_verification(db, &user.id, &hash, now_secs() + 86400).await?;
    let link = format!("{}/verify?token={}", request_origin(req), token);
    let mail = alias_core::email_rewrite::OutboundMail {
        from_email: format!("no-reply@{}", domain),
        from_name: Some("cf-secretemailalias".to_string()),
        to: user.email.clone(),
        reply_to: None,
        subject: "Verify your cf-secretemailalias email".to_string(),
        text: Some(format!("Confirm your account email:\n\n{}\n", link)),
        html: None,
        attachments: vec![],
        in_reply_to: None,
    };
    match crate::email::send::send_outbound(app, &mail).await {
        Ok(_) => {
            db::users::set_email_verified(db, &user.id, false).await?;
            Ok(true)
        }
        Err(err) => {
            worker::console_log!("verification email failed: {}", err);
            Ok(false)
        }
    }
}

async fn resend_verification(req: &mut Request, app: &App) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    if user.email_verified {
        return Ok(redirect_msg("/", "Email is already verified", true));
    }
    let db = db::db(app)?;
    match send_verification_email(req, app, &db, &user).await? {
        true => Ok(redirect_msg("/", "Verification email sent", true)),
        false => Ok(redirect_msg(
            "/",
            "Could not send verification email",
            false,
        )),
    }
}

async fn verify_email(req: &Request, app: &App) -> ApiResult<Response> {
    let q = query_params(req)?;
    let token = q.get("token").cloned().unwrap_or_default();
    if token.trim().is_empty() {
        return Ok(html_response(ui::error_page(
            "Invalid link",
            "Missing verification token.",
        )));
    }
    let db = db::db(app)?;
    let hash = alias_core::util::sha256_hex(token.as_bytes());
    let Some(user_id) = db::passkeys::consume_email_verification(&db, &hash, now_secs()).await?
    else {
        return Ok(html_response(ui::error_page(
            "Invalid link",
            "The verification link is invalid or has expired.",
        )));
    };
    db::users::set_email_verified(&db, &user_id, true).await?;
    Ok(redirect_msg(
        "/login",
        "Email verified — you can sign in now",
        true,
    ))
}

async fn domain_check_dns(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let Some((session, user)) = current_session(req, app).await? else {
        return Ok(redirect_to("/login"));
    };
    if !user.is_admin {
        return Ok(redirect_msg(
            "/domains",
            "Only administrators can check Cloudflare DNS",
            false,
        ));
    }
    let pairs = form_pairs(req).await?;
    require_csrf(&session, &pairs)?;
    let db = db::db(app)?;
    let Some(mut domain) = db::domains::find_domain_by_id(&db, id).await? else {
        return Ok(redirect_msg("/domains", "Domain not found", false));
    };
    let Some(zone_id) = domain.cloudflare_zone_id.clone() else {
        return Ok(redirect_msg(
            "/domains",
            "Run Cloudflare onboarding first (zone id missing)",
            false,
        ));
    };
    if app.config.cloudflare_api_token.is_none() {
        return Ok(redirect_msg(
            "/domains",
            "CLOUDFLARE_API_TOKEN is not configured",
            false,
        ));
    }
    match crate::cloudflare::check_dns(app, &domain.name, &zone_id).await {
        Ok(report) => {
            domain.routing_enabled = report.routing_ok;
            domain.sending_verified = report.sending_ok;
            db::domains::save_domain(&db, &domain).await?;
            if report.missing.is_empty() {
                Ok(redirect_msg(
                    "/domains",
                    &format!("DNS OK for {} (routing + sending verified)", domain.name),
                    true,
                ))
            } else {
                Ok(redirect_msg(
                    "/domains",
                    &format!(
                        "DNS missing for {}: {}",
                        domain.name,
                        report.missing.join(", ")
                    ),
                    false,
                ))
            }
        }
        Err(err) => Ok(redirect_msg("/domains", &err, false)),
    }
}
