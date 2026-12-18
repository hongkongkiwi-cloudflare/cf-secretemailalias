use super::{
    created_json, ensure_default_recipient, json_body, ok_json, opt_bool_field, opt_string_field,
    query_params, string_array_field, string_field, string_or_int_field, usable_domains,
};
use crate::auth;
use crate::config::App;
use crate::error::{json_response, ApiError, ApiResult};
use alias_core::alias_gen::{generate_local_part, is_valid_local_part, AliasFormat};
use alias_core::email_rules::{
    is_valid_email, normalize_domain, parse_contact, prefix_suggestion_from_hostname,
};
use alias_core::serializers::{
    simplelogin_activity, simplelogin_alias, simplelogin_contact, simplelogin_domain,
    simplelogin_mailbox,
};
use alias_core::signing::{sign_suffix, verify_suffix, SuffixError};
use alias_core::util::now_secs;
use serde_json::{json, Value};
use worker::{Method, Request, Response};

pub async fn route(
    req: &mut Request,
    app: &App,
    path: &str,
    method: Method,
) -> ApiResult<Response> {
    if method == Method::Post && path == "/api/auth/register" {
        return mobile_register(req, app).await;
    }
    if method == Method::Post && path == "/api/auth/activate" {
        return mobile_activate(req, app).await;
    }
    if method == Method::Post && path == "/api/auth/forgot_password" {
        return mobile_forgot_password(req, app).await;
    }
    if method == Method::Post && path == "/api/auth/reactivate" {
        return mobile_reactivate(req, app).await;
    }
    if method == Method::Patch && path == "/api/sudo" {
        return sudo_confirm(req, app).await;
    }
    if method == Method::Get && path == "/api/user/cookie_token" {
        return cookie_token(req, app).await;
    }
    if method == Method::Delete && path == "/api/user" {
        return delete_user_account(req, app).await;
    }
    if method == Method::Delete && path == "/api/setting/unlink_proton_account" {
        let _ = auth::authenticate_api_user(app, req.headers()).await?;
        return Ok(ok_json(&json!({ "ok": true })));
    }
    if method == Method::Get
        && (path == "/api/v4/alias/options"
            || path == "/api/v5/alias/options"
            || path == "/api/v1/alias/options")
    {
        return alias_options(req, app, path).await;
    }
    if (method == Method::Get || method == Method::Post) && path == "/api/v2/aliases" {
        return list_aliases(req, app, method).await;
    }
    if method == Method::Post
        && (path == "/api/v2/alias/custom/new" || path == "/api/v3/alias/custom/new")
    {
        return create_custom_alias(req, app).await;
    }
    if method == Method::Post && path == "/api/alias/random/new" {
        return create_random_alias(req, app).await;
    }
    if path == "/api/user_info" {
        return match &method {
            Method::Get => user_info(req, app).await,
            Method::Patch | Method::Put | Method::Post => update_user_info(req, app).await,
            _ => Err(ApiError::not_found("Not found")),
        };
    }
    if method == Method::Get && path == "/api/stats" {
        return stats(req, app).await;
    }
    if method == Method::Get && path == "/api/logout" {
        return logout(req, app).await;
    }
    if method == Method::Post && path == "/api/api_key" {
        return create_key(req, app).await;
    }
    if method == Method::Get && path == "/api/notifications" {
        let _ = auth::authenticate_api_user(app, req.headers()).await?;
        return Ok(ok_json(&json!({ "more": false, "notifications": [] })));
    }
    if path == "/api/setting" {
        return match &method {
            Method::Get => get_setting(req, app).await,
            Method::Patch | Method::Put | Method::Post => update_setting(req, app).await,
            _ => Err(ApiError::not_found("Not found")),
        };
    }
    if method == Method::Get && path == "/api/v2/setting/domains" {
        return setting_domains(req, app).await;
    }
    if method == Method::Get && (path == "/api/mailboxes" || path == "/api/v2/mailboxes") {
        return list_mailboxes(req, app).await;
    }
    if method == Method::Post && path == "/api/mailboxes" {
        return create_mailbox(req, app).await;
    }
    if method == Method::Get && path == "/api/custom_domains" {
        return list_custom_domains(req, app).await;
    }

    if let Some(rest) = path.strip_prefix("/api/aliases/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 1 {
            let id = parts[0];
            return match &method {
                Method::Get => get_alias(req, app, id).await,
                Method::Delete => delete_alias(req, app, id).await,
                Method::Put | Method::Patch => edit_alias(req, app, id).await,
                _ => Err(ApiError::not_found("Not found")),
            };
        }
        if parts.len() == 2 {
            let id = parts[0];
            match (parts[1], &method) {
                ("toggle", Method::Post) => return toggle_alias(req, app, id).await,
                ("activities", Method::Get) => return alias_activities(req, app, id).await,
                ("contacts", Method::Get) => return list_contacts(req, app, id).await,
                ("contacts", Method::Post) => return create_contact(req, app, id).await,
                _ => {}
            }
        }
    }
    if let Some(rest) = path.strip_prefix("/api/contacts/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 1 && method == Method::Delete {
            return delete_contact(req, app, parts[0]).await;
        }
        if parts.len() == 2 && parts[1] == "toggle" && method == Method::Post {
            return toggle_contact(req, app, parts[0]).await;
        }
    }
    if let Some(rest) = path.strip_prefix("/api/mailboxes/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 1 {
            return match &method {
                Method::Put | Method::Patch => update_mailbox(req, app, parts[0]).await,
                Method::Delete => delete_mailbox(req, app, parts[0]).await,
                _ => Err(ApiError::not_found("Not found")),
            };
        }
    }
    if let Some(rest) = path.strip_prefix("/api/custom_domains/") {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 1 && (method == Method::Patch || method == Method::Put) {
            return update_custom_domain(req, app, parts[0]).await;
        }
        if parts.len() == 2 && parts[1] == "trash" && method == Method::Get {
            return custom_domain_trash(req, app, parts[0]).await;
        }
    }

    Err(ApiError::not_found("Unknown SimpleLogin API endpoint"))
}

async fn alias_options(req: &mut Request, app: &App, path: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let domains = usable_domains(app, &user.id).await?;
    let db = crate::db::db(app)?;
    let q = query_params(req)?;
    let hostname = q.get("hostname").cloned().unwrap_or_default();
    let prefix = prefix_suggestion_from_hostname(&hostname);
    let exp = now_secs() + 86400;
    let is_v4 = path.starts_with("/api/v4") || path == "/api/v1/alias/options";
    let suffixes: Vec<Value> = domains
        .iter()
        .map(|d| {
            let token = sign_suffix(&app.config.app_secret, &user.id, &d.id, exp);
            if is_v4 {
                json!([format!("@{}", d.name), token])
            } else {
                json!({
                    "suffix": format!("@{}", d.name),
                    "signed_suffix": token,
                    "is_custom": d.owner_user_id.as_deref() == Some(user.id.as_str()),
                    "is_premium": false,
                })
            }
        })
        .collect();
    let mut body = json!({
        "can_create": !domains.is_empty(),
        "prefix_suggestion": prefix,
        "suffixes": suffixes,
    });
    if !hostname.is_empty() {
        if let Some(alias) = crate::db::aliases::find_recommended_alias(&db, &user.id, &hostname)
            .await
            .map_err(ApiError::from)?
        {
            body["recommendation"] = json!({ "alias": alias.email, "hostname": hostname });
        }
    }
    Ok(ok_json(&body))
}

async fn create_custom_alias(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    enforce_alias_rate(app, &user.id).await?;
    let q = query_params(req)?;
    let body = json_body(req).await?;

    let prefix = string_field(&body, "alias_prefix")
        .or_else(|| string_field(&body, "alias_local_part"))
        .ok_or_else(|| ApiError::bad_request("alias_prefix is required"))?;
    let signed_suffix = string_field(&body, "signed_suffix")
        .ok_or_else(|| ApiError::bad_request("signed_suffix is required"))?;
    let claims = verify_suffix(&app.config.app_secret, &user.id, &signed_suffix, now_secs())
        .map_err(|err| match err {
            SuffixError::Expired => {
                ApiError::precondition_failed("Alias suffix expired, please try again")
            }
            SuffixError::InvalidSignature | SuffixError::Malformed => {
                ApiError::bad_request("Invalid signed suffix")
            }
        })?;
    let domain = crate::db::domains::find_domain_by_id(&db, &claims.domain_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::bad_request("Unknown alias domain"))?;
    if !domain.is_shared && domain.owner_user_id.as_deref() != Some(user.id.as_str()) {
        return Err(ApiError::forbidden(
            "You cannot create aliases on this domain",
        ));
    }
    let local_part = prefix.trim().to_ascii_lowercase();
    if !is_valid_local_part(&local_part) {
        return Err(ApiError::bad_request(
            "Only lowercase letters, dots, numbers, dashes (-) and underscores (_) are supported.",
        ));
    }

    let requested_mailboxes = string_array_field(&body, "mailbox_ids").unwrap_or_default();
    let recipient_ids = if requested_mailboxes.is_empty() {
        ensure_default_recipient(&db, &user)
            .await
            .map_err(ApiError::from)?;
        crate::db::recipients::default_recipient(&db, &user.id)
            .await
            .map_err(ApiError::from)?
            .map(|r| vec![r.id])
            .unwrap_or_default()
    } else {
        resolve_recipient_ids(&db, &user.id, &requested_mailboxes).await?
    };

    let hostname = q
        .get("hostname")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let note = string_field(&body, "note");
    let name = string_field(&body, "name");
    let alias = crate::db::aliases::create_alias(
        &db,
        crate::db::aliases::NewAlias {
            user_id: &user.id,
            local_part: &local_part,
            domain: &domain.name,
            note: note.as_deref(),
            description: None,
            from_name: name.as_deref(),
            hostname: hostname.as_deref(),
            recipient_ids: &recipient_ids,
            label_ids: &[],
        },
    )
    .await?;
    Ok(created_json(&simplelogin_alias(&alias)))
}

async fn create_random_alias(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    enforce_alias_rate(app, &user.id).await?;
    let q = query_params(req)?;
    let body = json_body(req).await?;
    let settings = crate::db::users::get_settings(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    let mode = q
        .get("mode")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or(settings.alias_generator.clone());
    let format = match AliasFormat::parse(&mode) {
        Some(AliasFormat::Custom) | None => AliasFormat::Uuid,
        Some(f) => f,
    };
    let domains = usable_domains(app, &user.id).await?;
    let domain = settings
        .default_domain_id
        .as_deref()
        .and_then(|id| domains.iter().find(|d| d.id == id))
        .or_else(|| domains.first())
        .ok_or_else(|| {
            ApiError::bad_request("No alias domain configured. Add a domain in the web UI.")
        })?;
    ensure_default_recipient(&db, &user)
        .await
        .map_err(ApiError::from)?;
    let recipient_ids: Vec<String> = crate::db::recipients::default_recipient(&db, &user.id)
        .await
        .map_err(ApiError::from)?
        .map(|r| vec![r.id])
        .unwrap_or_default();
    if recipient_ids.is_empty() {
        return Err(ApiError::bad_request(
            "Add a recipient/mailbox before creating aliases.",
        ));
    }
    let hostname = q
        .get("hostname")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let note = string_field(&body, "note");
    for _ in 0..8 {
        let local_part = generate_local_part(format, None).map_err(ApiError::bad_request)?;
        let attempt = crate::db::aliases::create_alias(
            &db,
            crate::db::aliases::NewAlias {
                user_id: &user.id,
                local_part: &local_part,
                domain: &domain.name,
                note: note.as_deref(),
                description: None,
                from_name: None,
                hostname: hostname.as_deref(),
                recipient_ids: &recipient_ids,
                label_ids: &[],
            },
        )
        .await;
        match attempt {
            Ok(alias) => return Ok(created_json(&simplelogin_alias(&alias))),
            Err(err) if err.status == 409 => continue,
            Err(err) => return Err(err),
        }
    }
    Err(ApiError::internal("Could not generate a unique alias"))
}

async fn user_info(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    Ok(ok_json(&user_info_value(&user, app)))
}

fn user_info_value(user: &alias_core::models::User, app: &App) -> Value {
    json!({
        "name": user.name.clone().unwrap_or_default(),
        "is_premium": user.is_premium,
        "email": user.email,
        "in_trial": false,
        "trial_end_timestamp": Value::Null,
        "profile_picture_url": Value::Null,
        "max_alias_free_plan": 100000,
        "can_create_reverse_alias": app.config.outbound_capable(),
    })
}

async fn update_user_info(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    if let Some(name) = opt_string_field(&body, "name") {
        crate::db::users::update_profile(&db, &user.id, name.as_deref(), None)
            .await
            .map_err(ApiError::from)?;
    }
    let updated = crate::db::users::find_user_by_id(&db, &user.id)
        .await
        .map_err(ApiError::from)?
        .unwrap_or(user);
    Ok(ok_json(&user_info_value(&updated, app)))
}

async fn stats(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let s = crate::db::aliases::stats_for_user(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(ok_json(&json!({
        "nb_alias": s.nb_alias,
        "nb_block": s.nb_block,
        "nb_forward": s.nb_forward,
        "nb_reply": s.nb_reply,
    })))
}

async fn logout(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (key, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    crate::db::api_keys::revoke_api_key(&db, &user.id, &key.id)
        .await
        .map_err(ApiError::from)?;
    Ok(ok_json(&json!({ "ok": true, "logged_out": true })))
}

async fn create_key(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let device = string_field(&body, "device").unwrap_or_else(|| "API Key".to_string());
    let (raw, hash, prefix) = auth::generate_api_key();
    crate::db::api_keys::create_api_key(&db, &user.id, Some(&device), &hash, &prefix, None)
        .await
        .map_err(ApiError::from)?;
    Ok(created_json(&json!({ "api_key": raw })))
}

async fn list_aliases(req: &mut Request, app: &App, method: Method) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let q = query_params(req)?;
    let search = if method == Method::Post {
        let body = json_body(req).await?;
        body.get("query")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        q.get("query").cloned().unwrap_or_default()
    };
    let page_id: i64 = q
        .get("page_id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        .max(0);
    let pinned = if q.contains_key("pinned") {
        "true".to_string()
    } else {
        String::new()
    };
    let active = if q.contains_key("disabled") {
        "false".to_string()
    } else if q.contains_key("enabled") {
        "true".to_string()
    } else {
        String::new()
    };
    let limit = 20;
    let offset = (page_id * limit as i64).min(i32::MAX as i64) as i32;
    let params = crate::db::aliases::AliasListParams {
        user_id: user.id.clone(),
        deleted: "without".into(),
        active,
        pinned,
        search: search.trim().to_string(),
        domain: String::new(),
        sort_col: "sl_default".into(),
        sort_dir: "DESC".into(),
        limit,
        offset,
    };
    let result = crate::db::aliases::list_aliases(&db, &params)
        .await
        .map_err(ApiError::from)?;
    let aliases: Vec<Value> = result.aliases.iter().map(simplelogin_alias).collect();
    Ok(ok_json(&json!({ "aliases": aliases })))
}

async fn get_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = crate::db::aliases::get_alias_hydrated(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    Ok(ok_json(&simplelogin_alias(&alias)))
}

async fn toggle_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = crate::db::aliases::get_alias_for_user(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    let new_state = !alias.enabled;
    crate::db::aliases::set_enabled(&db, &alias.id, &user.id, new_state)
        .await
        .map_err(ApiError::from)?;
    Ok(ok_json(&json!({ "enabled": new_state })))
}

async fn delete_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = crate::db::aliases::get_alias_for_user(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    crate::db::aliases::soft_delete_alias(&db, &alias.id, &user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(ok_json(&json!({ "deleted": true })))
}

async fn edit_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let mut alias = crate::db::aliases::get_alias_for_user(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    let body = json_body(req).await?;
    if let Some(note) = opt_string_field(&body, "note") {
        alias.note = note;
    }
    if let Some(name) = opt_string_field(&body, "name") {
        alias.from_name = name;
    }
    if let Some(disable_pgp) = opt_bool_field(&body, "disable_pgp") {
        alias.disable_pgp = Some(disable_pgp);
    }
    if let Some(pinned) = opt_bool_field(&body, "pinned") {
        alias.pinned = pinned;
    }
    if let Some(mailbox_ids) = string_array_field(&body, "mailbox_ids") {
        if !mailbox_ids.is_empty() {
            let resolved = resolve_recipient_ids(&db, &user.id, &mailbox_ids).await?;
            crate::db::aliases::set_alias_recipients(&db, &alias.id, &resolved)
                .await
                .map_err(ApiError::from)?;
        }
    }
    alias.updated_at = now_secs();
    crate::db::aliases::update_alias(&db, &alias)
        .await
        .map_err(ApiError::from)?;
    let hydrated = crate::db::aliases::get_alias_hydrated(&db, &user.id, &alias.id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    let mut value = simplelogin_alias(&hydrated);
    value["ok"] = Value::Bool(true);
    Ok(ok_json(&value))
}

async fn alias_activities(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = crate::db::aliases::get_alias_for_user(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    let q = query_params(req)?;
    let page_id: i64 = q
        .get("page_id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        .max(0);
    let activities =
        crate::db::activities::list_activities(&db, &alias.id, 20, (page_id * 20) as i32)
            .await
            .map_err(ApiError::from)?;
    let values: Vec<Value> = activities.iter().map(simplelogin_activity).collect();
    Ok(ok_json(&json!({ "activities": values })))
}

async fn list_contacts(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = crate::db::aliases::get_alias_for_user(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    let q = query_params(req)?;
    let page_id: i64 = q
        .get("page_id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        .max(0);
    let contacts = crate::db::contacts::list_contacts(&db, &alias.id, 20, (page_id * 20) as i32)
        .await
        .map_err(ApiError::from)?;
    let values: Vec<Value> = contacts
        .iter()
        .map(|c| simplelogin_contact(c, &alias.domain))
        .collect();
    Ok(ok_json(&json!({ "contacts": values })))
}

async fn create_contact(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = crate::db::aliases::get_alias_for_user(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    if !app.config.outbound_capable() {
        return Err(ApiError::forbidden(
            "Please upgrade to create a reverse-alias",
        ));
    }
    let body = json_body(req).await?;
    let raw_contact = string_field(&body, "contact")
        .ok_or_else(|| ApiError::bad_request("contact is required"))?;
    let (name, email) = parse_contact(&raw_contact)
        .ok_or_else(|| ApiError::bad_request("Invalid contact email"))?;
    let (contact, existed) =
        crate::db::contacts::create_contact(&db, &alias.id, &user.id, &email, name.as_deref())
            .await
            .map_err(ApiError::from)?;
    let mut value = simplelogin_contact(&contact, &alias.domain);
    value["existed"] = Value::Bool(existed);
    Ok(json_response(if existed { 200 } else { 201 }, &value))
}

async fn toggle_contact(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let contact = crate::db::contacts::get_contact_for_user(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Contact not found"))?;
    let new_block = !contact.block_forward;
    crate::db::contacts::set_block_forward(&db, &user.id, &contact.id, new_block)
        .await
        .map_err(ApiError::from)?;
    Ok(ok_json(&json!({ "block_forward": new_block })))
}

async fn delete_contact(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let deleted = crate::db::contacts::delete_contact(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?;
    if !deleted {
        return Err(ApiError::not_found("Contact not found"));
    }
    Ok(ok_json(&json!({ "deleted": true })))
}

async fn list_mailboxes(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    ensure_default_recipient(&db, &user)
        .await
        .map_err(ApiError::from)?;
    let list = crate::db::recipients::list_recipients(&db, &user.id, false)
        .await
        .map_err(ApiError::from)?;
    let mut mailboxes = Vec::with_capacity(list.len());
    for r in &list {
        let nb = crate::db::recipients::count_aliases_for_recipient(&db, &r.id)
            .await
            .map_err(ApiError::from)?;
        mailboxes.push(simplelogin_mailbox(r, nb));
    }
    Ok(ok_json(&json!({ "mailboxes": mailboxes })))
}

async fn create_mailbox(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let email = string_field(&body, "email")
        .ok_or_else(|| ApiError::bad_request("email is required"))?
        .trim()
        .to_ascii_lowercase();
    if !is_valid_email(&email) {
        return Err(ApiError::bad_request("Invalid email address"));
    }
    let make_default = opt_bool_field(&body, "default").unwrap_or(false);
    let recipient =
        crate::db::recipients::create_recipient(&db, &user.id, &email, make_default, true)
            .await
            .map_err(|e| {
                if e.to_string().contains("UNIQUE") {
                    ApiError::bad_request("Mailbox already exists")
                } else {
                    ApiError::from(e)
                }
            })?;
    Ok(created_json(&simplelogin_mailbox(&recipient, 0)))
}

async fn update_mailbox(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let recipient = crate::db::recipients::get_recipient(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Mailbox not found"))?;
    let body = json_body(req).await?;
    if opt_bool_field(&body, "default").unwrap_or(false) {
        crate::db::recipients::set_default_recipient(&db, &user.id, &recipient.id)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(email) = string_field(&body, "email") {
        let email = email.trim().to_ascii_lowercase();
        if !is_valid_email(&email) {
            return Err(ApiError::bad_request("Invalid email address"));
        }
        crate::db::recipients::update_email(&db, &user.id, &recipient.id, &email)
            .await
            .map_err(ApiError::from)?;
    }
    let updated = crate::db::recipients::get_recipient(&db, &user.id, &recipient.id)
        .await
        .map_err(ApiError::from)?
        .unwrap_or(recipient);
    Ok(ok_json(&simplelogin_mailbox(&updated, 0)))
}

async fn delete_mailbox(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let recipient = crate::db::recipients::get_recipient(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Mailbox not found"))?;
    if recipient.is_default {
        return Err(ApiError::bad_request(
            "You cannot delete the default mailbox",
        ));
    }
    let body = json_body(req).await?;
    if let Some(raw_transfer) = string_or_int_field(&body, "transfer_aliases_to") {
        let transfer = if raw_transfer == "-1" {
            None
        } else {
            crate::db::recipients::get_recipient(&db, &user.id, &raw_transfer)
                .await
                .map_err(ApiError::from)?
                .map(|r| r.id)
                .or(Some(raw_transfer))
        };
        crate::db::recipients::delete_recipient(&db, &user.id, &recipient.id, transfer.as_deref())
            .await
            .map_err(ApiError::from)?;
    } else {
        crate::db::recipients::delete_recipient(&db, &user.id, &recipient.id, None)
            .await
            .map_err(ApiError::from)?;
    }
    Ok(ok_json(&json!({ "deleted": true })))
}

fn setting_value(settings: &alias_core::models::UserSettings, domain_name: Option<&str>) -> Value {
    json!({
        "alias_generator": settings.alias_generator,
        "notification": settings.notification,
        "random_alias_default_domain": domain_name,
        "sender_format": settings.sender_format,
        "random_alias_suffix": settings.random_alias_suffix,
    })
}

async fn current_default_domain_name(
    app: &App,
    user_id: &str,
    settings: &alias_core::models::UserSettings,
) -> ApiResult<Option<String>> {
    let domains = usable_domains(app, user_id).await?;
    Ok(settings
        .default_domain_id
        .as_deref()
        .and_then(|id| domains.iter().find(|d| d.id == id))
        .or_else(|| domains.first())
        .map(|d| d.name.clone()))
}

async fn get_setting(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let settings = crate::db::users::get_settings(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    let domain_name = current_default_domain_name(app, &user.id, &settings).await?;
    Ok(ok_json(&setting_value(&settings, domain_name.as_deref())))
}

async fn update_setting(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let mut settings = crate::db::users::get_settings(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    if let Some(gen) = string_field(&body, "alias_generator") {
        if !matches!(gen.as_str(), "uuid" | "word") {
            return Err(ApiError::bad_request(
                "alias_generator must be uuid or word",
            ));
        }
        settings.alias_generator = gen;
    }
    if let Some(notif) = opt_bool_field(&body, "notification") {
        settings.notification = notif;
    }
    if let Some(fmt) = string_field(&body, "sender_format") {
        if !matches!(
            fmt.as_str(),
            "AT" | "A" | "NAME_ONLY" | "AT_ONLY" | "NO_NAME"
        ) {
            return Err(ApiError::bad_request("Invalid sender_format"));
        }
        settings.sender_format = fmt;
    }
    if let Some(suffix) = string_field(&body, "random_alias_suffix") {
        settings.random_alias_suffix = suffix;
    }
    if let Some(domain_name) = string_field(&body, "random_alias_default_domain") {
        let domain = crate::db::domains::find_domain_by_name(&db, &normalize_domain(&domain_name))
            .await
            .map_err(ApiError::from)?;
        let Some(domain) = domain else {
            return Err(ApiError::bad_request("Unknown domain"));
        };
        if !domain.is_shared && domain.owner_user_id.as_deref() != Some(user.id.as_str()) {
            return Err(ApiError::forbidden("You cannot use this domain"));
        }
        settings.default_domain_id = Some(domain.id);
    }
    crate::db::users::save_settings(&db, &settings)
        .await
        .map_err(ApiError::from)?;
    let domain_name = current_default_domain_name(app, &user.id, &settings).await?;
    Ok(ok_json(&setting_value(&settings, domain_name.as_deref())))
}

async fn setting_domains(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let domains = usable_domains(app, &user.id).await?;
    let values: Vec<Value> = domains
        .iter()
        .map(|d| {
            json!({
                "domain": d.name,
                "is_custom": d.owner_user_id.as_deref() == Some(user.id.as_str()),
            })
        })
        .collect();
    Ok(ok_json(&Value::Array(values)))
}

async fn enforce_alias_rate(app: &App, user_id: &str) -> ApiResult<()> {
    let db = crate::db::db(app)?;
    let key = format!("alias:{}", user_id);
    let over = crate::db::ratelimit::enforce(&db, &key, 60, 3600, now_secs())
        .await
        .map_err(ApiError::from)?;
    if over {
        return Err(ApiError::too_many(
            "Alias creation limit reached. Try again later.",
        ));
    }
    Ok(())
}

async fn domain_value(
    db: &worker::d1::D1Database,
    user_id: &str,
    d: &alias_core::models::Domain,
) -> ApiResult<Value> {
    let mut mailboxes = crate::db::domains::domain_mailboxes(db, &d.id)
        .await
        .map_err(ApiError::from)?;
    if mailboxes.is_empty() {
        if let Some(dr) = crate::db::recipients::default_recipient(db, user_id)
            .await
            .map_err(ApiError::from)?
        {
            mailboxes.push(alias_core::models::RecipientRef {
                id: dr.id,
                num_id: dr.num_id,
                email: dr.email,
                pgp_public_key: dr.pgp_public_key,
                pgp_fingerprint: dr.pgp_fingerprint,
            });
        }
    }
    let nb_alias = crate::db::domains::count_aliases_for_domain_user(db, user_id, &d.name)
        .await
        .map_err(ApiError::from)?;
    Ok(simplelogin_domain(d, &mailboxes, nb_alias))
}

async fn custom_domain_trash(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let domain = crate::db::domains::find_domain_by_id(&db, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::forbidden("Forbidden"))?;
    if domain.owner_user_id.as_deref() != Some(user.id.as_str()) && !user.is_admin {
        return Err(ApiError::forbidden("Forbidden"));
    }
    let deleted = crate::db::aliases::deleted_aliases_for_domain(&db, &user.id, &domain.name)
        .await
        .map_err(ApiError::from)?;
    let values: Vec<Value> = deleted
        .iter()
        .map(|a| {
            json!({
                "alias": a.email,
                "deletion_timestamp": a.deleted_at.unwrap_or(a.updated_at),
            })
        })
        .collect();
    Ok(ok_json(&json!({ "aliases": values })))
}

async fn list_custom_domains(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let domains = usable_domains(app, &user.id).await?;
    let db = crate::db::db(app)?;
    let mut owned: Vec<Value> = Vec::new();
    for d in domains
        .iter()
        .filter(|d| d.owner_user_id.as_deref() == Some(user.id.as_str()))
    {
        owned.push(domain_value(&db, &user.id, d).await?);
    }
    Ok(ok_json(&json!({ "custom_domains": owned })))
}

async fn update_custom_domain(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let mut domain = crate::db::domains::find_domain_by_id(&db, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Domain not found"))?;
    if domain.owner_user_id.as_deref() != Some(user.id.as_str()) && !user.is_admin {
        return Err(ApiError::forbidden("You do not own this domain"));
    }
    let body = json_body(req).await?;
    if let Some(catch_all) = opt_bool_field(&body, "catch_all") {
        domain.catch_all = catch_all;
    }
    if let Some(random_prefix) = opt_bool_field(&body, "random_prefix_generation") {
        domain.random_prefix_generation = random_prefix;
    }
    if let Some(name) = opt_string_field(&body, "name") {
        domain.display_name = name;
    }
    if let Some(mailbox_ids) = string_array_field(&body, "mailbox_ids") {
        let resolved = resolve_recipient_ids(&db, &user.id, &mailbox_ids).await?;
        crate::db::domains::set_domain_mailboxes(&db, &domain.id, &resolved)
            .await
            .map_err(ApiError::from)?;
    }
    crate::db::domains::save_domain(&db, &domain)
        .await
        .map_err(ApiError::from)?;
    let value = domain_value(&db, &user.id, &domain).await?;
    let mut response = serde_json::Map::new();
    response.insert("custom_domain".to_string(), value.clone());
    if let Value::Object(map) = value {
        for (k, v) in map {
            response.insert(k, v);
        }
    }
    Ok(ok_json(&Value::Object(response)))
}

async fn resolve_recipient_ids(
    db: &worker::d1::D1Database,
    user_id: &str,
    ids: &[String],
) -> ApiResult<Vec<String>> {
    let mut resolved = Vec::with_capacity(ids.len());
    for rid in ids {
        let recipient = crate::db::recipients::get_recipient(db, user_id, rid)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::bad_request(format!("Invalid mailbox id: {}", rid)))?;
        resolved.push(recipient.id);
    }
    Ok(resolved)
}

async fn mobile_register(req: &mut Request, app: &App) -> ApiResult<Response> {
    if !app.config.registration_open {
        return Err(ApiError::forbidden("Registration is closed"));
    }
    let body = json_body(req).await?;
    let email = string_field(&body, "email")
        .ok_or_else(|| ApiError::unprocessable("The email field is required.", "email"))?
        .trim()
        .to_ascii_lowercase();
    let password = string_field(&body, "password")
        .ok_or_else(|| ApiError::unprocessable("The password field is required.", "password"))?;
    if !is_valid_email(&email) {
        return Err(ApiError::unprocessable(
            "The email must be a valid address.",
            "email",
        ));
    }
    if password.len() < 8 {
        return Err(ApiError::unprocessable(
            "The password must be at least 8 characters.",
            "password",
        ));
    }
    let db = crate::db::db(app)?;
    if crate::db::users::find_user_by_email(&db, &email)
        .await
        .map_err(ApiError::from)?
        .is_some()
    {
        return Err(ApiError::unprocessable(
            "The email has already been taken.",
            "email",
        ));
    }
    let (hash, algo) =
        auth::hash_password(&password, app.config.password_hasher).map_err(ApiError::internal)?;
    let user = crate::db::users::create_user(
        &db,
        crate::db::users::NewUser {
            email: &email,
            username: None,
            name: None,
            password_hash: Some(&hash),
            password_algo: Some(&algo),
            is_admin: false,
        },
    )
    .await?;
    let _ = ensure_default_recipient(&db, &user).await;
    Ok(ok_json(&json!({
        "msg": "Account created. You can now log in."
    })))
}

async fn mobile_activate(req: &mut Request, app: &App) -> ApiResult<Response> {
    let body = json_body(req).await?;
    let email =
        string_field(&body, "email").ok_or_else(|| ApiError::bad_request("email is required"))?;
    let db = crate::db::db(app)?;
    if crate::db::users::find_user_by_email(&db, &email)
        .await
        .map_err(ApiError::from)?
        .is_some()
    {
        Ok(ok_json(&json!({ "msg": "Account activated" })))
    } else {
        Err(ApiError::bad_request("Invalid activation request"))
    }
}

async fn mobile_forgot_password(req: &mut Request, _app: &App) -> ApiResult<Response> {
    let body = json_body(req).await?;
    let _email = string_field(&body, "email").unwrap_or_default();
    // Always return ok to avoid account enumeration. Self-hosted admins can reset
    // passwords from /users; no outbound reset email is sent.
    Ok(ok_json(&json!({ "ok": true })))
}

async fn mobile_reactivate(req: &mut Request, app: &App) -> ApiResult<Response> {
    let body = json_body(req).await?;
    let email =
        string_field(&body, "email").ok_or_else(|| ApiError::bad_request("email is required"))?;
    let db = crate::db::db(app)?;
    if crate::db::users::find_user_by_email(&db, &email)
        .await
        .map_err(ApiError::from)?
        .is_some()
    {
        Ok(ok_json(&json!({ "msg": "Account is active" })))
    } else {
        Err(ApiError::bad_request("User not found"))
    }
}

async fn sudo_confirm(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let body = json_body(req).await?;
    let password = string_field(&body, "password").unwrap_or_default();
    let ok = user
        .password_hash
        .as_deref()
        .map(|h| auth::verify_password(h, &password))
        .unwrap_or(false);
    if ok {
        Ok(ok_json(&json!({ "ok": true })))
    } else {
        Err(ApiError::unauthorized("Incorrect password"))
    }
}

async fn cookie_token(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let token = alias_core::signing::sign_mfa(&app.config.app_secret, &user.id, now_secs() + 300);
    Ok(ok_json(&json!({ "token": token })))
}

async fn delete_user_account(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let keys = crate::db::archive::delete_all_for_user(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    if !keys.is_empty() {
        crate::archive::delete_keys(app, &keys).await;
    }
    crate::db::users::delete_user(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(ok_json(&json!({ "ok": true })))
}
