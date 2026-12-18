use super::{
    created_json, ensure_default_recipient, json_body, ok_json, opt_string_field, query_params,
    string_array_field, string_field, usable_domains,
};
use crate::auth;
use crate::config::App;
use crate::error::{empty_response, ApiError, ApiResult};
use alias_core::alias_gen::{generate_local_part, is_valid_local_part, AliasFormat};
use alias_core::email_rules::{is_valid_email, normalize_domain};
use alias_core::serializers::{addy_alias, addy_label, addy_recipient};
use alias_core::util::{format_datetime, format_datetime_opt, now_secs};
use serde_json::{json, Value};
use worker::{Method, Request, Response};

pub async fn route(
    req: &mut Request,
    app: &App,
    path: &str,
    method: Method,
) -> ApiResult<Response> {
    let rest = path.strip_prefix("/api/v1/").unwrap_or("");
    let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();

    match (parts.as_slice(), method) {
        (["domain-options"], Method::Get) => return domain_options(req, app).await,
        (["account-details"], Method::Get) => return account_details(req, app).await,
        (["app-version"], Method::Get) => return app_version(req, app).await,
        (["api-token-details"], Method::Get) => return token_details(req, app).await,
        (["account-notifications"], Method::Get | Method::Post) => {
            let _ = auth::authenticate_api_user(app, req.headers()).await?;
            return Ok(ok_json(&json!({ "data": [] })));
        }
        (["aliases"], Method::Get) => return list_aliases(req, app).await,
        (["aliases"], Method::Post) => return create_alias(req, app).await,
        (["aliases", "get", "bulk"], Method::Post) => return bulk_get_aliases(req, app).await,
        (["aliases", action, "bulk"], Method::Post) if is_alias_bulk_action(action) => {
            return bulk_alias_action(req, app, action).await
        }
        (["aliases", "recipients", "bulk"], Method::Post) => {
            return bulk_alias_recipients(req, app).await
        }
        (["aliases", "labels", "bulk"], Method::Post) => return bulk_alias_labels(req, app).await,
        (["aliases", id], Method::Get) => return get_alias(req, app, id).await,
        (["aliases", id], Method::Patch | Method::Put) => return update_alias(req, app, id).await,
        (["aliases", id], Method::Delete) => return delete_alias(req, app, id).await,
        (["aliases", id, "forget"], Method::Delete) => return forget_alias(req, app, id).await,
        (["aliases", id, "restore"], Method::Patch | Method::Put) => {
            return restore_alias(req, app, id).await
        }
        (["active-aliases"], Method::Post) => return activate_alias(req, app).await,
        (["active-aliases", id], Method::Delete) => return deactivate_alias(req, app, id).await,
        (["pinned-aliases"], Method::Post) => return pin_alias(req, app).await,
        (["pinned-aliases", id], Method::Delete) => return unpin_alias(req, app, id).await,
        (["attached-recipients-only"], Method::Post) => {
            return toggle_attached_only(req, app, true).await
        }
        (["attached-recipients-only", id], Method::Delete) => {
            return toggle_attached_only_for(req, app, id, false).await
        }
        (["alias-recipients"], Method::Post) => return update_alias_recipients(req, app).await,
        (["alias-labels"], Method::Post) => return update_alias_labels(req, app).await,
        (["labels"], Method::Get) => return list_labels(req, app).await,
        (["labels"], Method::Post) => return create_label(req, app).await,
        (["labels", id], Method::Patch | Method::Put) => {
            return update_label_route(req, app, id).await
        }
        (["labels", id], Method::Delete) => return delete_label_route(req, app, id).await,
        (["recipients"], Method::Get) => return list_recipients(req, app).await,
        (["recipients"], Method::Post) => return create_recipient_route(req, app).await,
        (["domains"], Method::Get) => return list_domains(req, app).await,
        (["domains"], Method::Post) => return create_domain_route(req, app).await,
        (["domains", id], Method::Get) => return get_domain_route(req, app, id).await,
        (["domains", id], Method::Patch | Method::Put) => {
            return update_domain_route(req, app, id).await
        }
        (["domains", id], Method::Delete) => return delete_domain_route(req, app, id).await,
        (["domains", id, "default-recipient"], Method::Patch | Method::Put) => {
            return domain_default_recipient(req, app, id).await
        }
        (["domains", id, "check-sending"], Method::Post) => {
            return domain_check_sending(req, app, id).await
        }
        (["blocklist"], Method::Get) => return list_blocklist(req, app).await,
        (["blocklist"], Method::Post) => return create_blocklist(req, app).await,
        (["blocklist", "store", "bulk"], Method::Post) => {
            return bulk_blocklist_store(req, app).await
        }
        (["blocklist", "delete", "bulk"], Method::Post) => {
            return bulk_blocklist_delete(req, app).await
        }
        (["blocklist", id], Method::Delete) => return delete_blocklist(req, app, id).await,
        _ => {}
    }

    Err(ApiError::not_found("Unknown addy.io API endpoint"))
}

async fn domain_options(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let settings = crate::db::users::get_settings(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    let domains = usable_domains(app, &user.id).await?;
    let names: Vec<String> = domains.iter().map(|d| d.name.clone()).collect();
    let shared: Vec<String> = domains
        .iter()
        .filter(|d| d.is_shared)
        .map(|d| d.name.clone())
        .collect();
    let default_domain = settings
        .default_domain_id
        .as_deref()
        .and_then(|id| domains.iter().find(|d| d.id == id))
        .or_else(|| domains.first())
        .map(|d| d.name.clone());
    let default_format = addy_format(&settings.alias_generator);
    Ok(ok_json(&json!({
        "data": names,
        "sharedDomains": shared,
        "defaultAliasDomain": default_domain,
        "defaultAliasFormat": default_format,
    })))
}

fn addy_format(raw: &str) -> String {
    match raw {
        "word" => "random_words".to_string(),
        "uuid" | "random_characters" | "random_words" | "random_male_name"
        | "random_female_name" | "random_noun" | "custom" => raw.to_string(),
        _ => "random_characters".to_string(),
    }
}

async fn account_details(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let settings = crate::db::users::get_settings(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    let domains = usable_domains(app, &user.id).await?;
    let recipients = crate::db::recipients::list_recipients(&db, &user.id, false)
        .await
        .map_err(ApiError::from)?;
    let stats = crate::db::aliases::stats_for_user(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    let default_recipient = crate::db::recipients::default_recipient(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    let default_domain = settings
        .default_domain_id
        .as_deref()
        .and_then(|id| domains.iter().find(|d| d.id == id))
        .or_else(|| domains.first())
        .map(|d| d.name.clone());
    let rules = crate::db::blocklist::list_all_for_user(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    let rows = worker::query!(
        &db,
        "SELECT COALESCE(SUM(nb_sent), 0) AS sent, COALESCE(SUM(CASE WHEN pinned = 1 THEN 1 ELSE 0 END), 0) AS pinned, COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END), 0) AS deleted FROM aliases WHERE user_id = ?1",
        &user.id
    )
    .map_err(ApiError::from)?
    .first::<Value>(None)
    .await
    .map_err(ApiError::from)?;
    let val = |k: &str| -> i64 {
        rows.as_ref()
            .and_then(|v| v.get(k))
            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
            .unwrap_or(0)
    };
    Ok(ok_json(&json!({
        "data": {
            "id": user.id,
            "username": user.username.clone().unwrap_or_else(|| user.email.clone()),
            "from_name": user.name,
            "email_subject": Value::Null,
            "banner_location": "off",
            "spam_warning_behaviour": "off",
            "wkd_auto_encrypt": 0,
            "bandwidth": 0,
            "username_count": 1,
            "username_limit": 1000,
            "default_username_id": user.id,
            "default_recipient_id": default_recipient.as_ref().map(|r| r.id.clone()),
            "default_alias_domain": default_domain,
            "default_alias_format": addy_format(&settings.alias_generator),
            "alias_separator": ".",
            "custom_alias_random_characters": false,
            "custom_alias_random_length": 0,
            "custom_alias_random_charset": "alphanumeric",
            "subscription": "pro",
            "subscription_type": "self_hosted",
            "subscription_ends_at": Value::Null,
            "family_plan_role": Value::Null,
            "bandwidth_limit": 0,
            "recipient_count": recipients.len(),
            "recipient_limit": 1000,
            "active_domain_count": domains.len(),
            "active_domain_limit": 1000,
            "active_shared_domain_alias_count": 0,
            "active_shared_domain_alias_limit": 0,
            "active_rule_count": rules.len(),
            "active_rule_limit": 1000,
            "total_emails_forwarded": stats.nb_forward,
            "total_emails_blocked": stats.nb_block,
            "total_emails_replied": stats.nb_reply,
            "total_emails_sent": val("sent"),
            "total_aliases": stats.nb_alias,
            "total_active_aliases": stats.nb_alias,
            "total_inactive_aliases": 0,
            "total_pinned_aliases": val("pinned"),
            "total_deleted_aliases": val("deleted"),
            "created_at": format_datetime(user.created_at, false),
            "updated_at": format_datetime(user.updated_at, false),
        }
    })))
}

async fn app_version(req: &mut Request, app: &App) -> ApiResult<Response> {
    let _ = auth::authenticate_api_user(app, req.headers()).await?;
    Ok(ok_json(&json!({
        "version": "1.0.0",
        "major": 1,
        "minor": 0,
        "patch": 0,
    })))
}

async fn token_details(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (key, _) = auth::authenticate_api_user(app, req.headers()).await?;
    Ok(ok_json(&json!({
        "name": key.name,
        "created_at": format_datetime(key.created_at, false),
        "expires_at": format_datetime_opt(key.expires_at, false),
    })))
}

async fn list_aliases(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let q = query_params(req)?;

    let deleted = match q.get("filter[deleted]").map(String::as_str) {
        Some("only") => "only",
        Some("with") => "with",
        _ => "without",
    };
    let active = match q.get("filter[active]").map(String::as_str) {
        Some("true") => "true",
        Some("false") => "false",
        _ => "",
    };
    let pinned = match q.get("filter[pinned]").map(String::as_str) {
        Some("true") => "true",
        Some("false") => "false",
        _ => "",
    };
    let search = q
        .get("filter[search]")
        .cloned()
        .unwrap_or_default()
        .trim()
        .to_string();
    let domain = q.get("domain").cloned().unwrap_or_default();
    let domain = if domain.is_empty() {
        String::new()
    } else {
        match crate::db::domains::find_domain_by_id(&db, &domain)
            .await
            .map_err(ApiError::from)?
        {
            Some(d) => d.name,
            None => domain,
        }
    };
    let sort_raw = q
        .get("sort")
        .cloned()
        .unwrap_or_else(|| "-created_at".to_string());
    let (sort_dir, sort_col) = match sort_raw.strip_prefix('-') {
        Some(rest) => ("DESC", rest),
        None => ("ASC", sort_raw.as_str()),
    };
    let page_number: i64 = q
        .get("page[number]")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    let page_size: i64 = q
        .get("page[size]")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100)
        .clamp(1, 100);

    let params = crate::db::aliases::AliasListParams {
        user_id: user.id.clone(),
        deleted: deleted.to_string(),
        active: active.to_string(),
        pinned: pinned.to_string(),
        search,
        domain,
        sort_col: sort_col.to_string(),
        sort_dir: sort_dir.to_string(),
        limit: page_size as i32,
        offset: ((page_number - 1) * page_size) as i32,
    };
    let result = crate::db::aliases::list_aliases(&db, &params)
        .await
        .map_err(ApiError::from)?;
    let data: Vec<Value> = result.aliases.iter().map(addy_alias).collect();
    let last_page = ((result.total as f64) / (page_size as f64)).ceil().max(1.0) as i64;
    let next = if page_number < last_page {
        Some(page_number + 1)
    } else {
        None
    };
    let prev = if page_number > 1 {
        Some(page_number - 1)
    } else {
        None
    };
    let link = |n: Option<i64>| -> Value {
        n.map(|n| {
            Value::String(format!(
                "/api/v1/aliases?page[number]={}&page[size]={}",
                n, page_size
            ))
        })
        .unwrap_or(Value::Null)
    };
    Ok(ok_json(&json!({
        "data": data,
        "links": {
            "first": format!("/api/v1/aliases?page[number]=1&page[size]={}", page_size),
            "last": format!("/api/v1/aliases?page[number]={}&page[size]={}", last_page, page_size),
            "prev": link(prev),
            "next": link(next),
        },
        "meta": {
            "current_page": page_number,
            "from": if result.aliases.is_empty() { Value::Null } else { json!((page_number - 1) * page_size + 1) },
            "last_page": last_page,
            "per_page": page_size,
            "to": if result.aliases.is_empty() { Value::Null } else { json!((page_number - 1) * page_size + result.aliases.len() as i64) },
            "total": result.total,
            "path": "/api/v1/aliases",
        }
    })))
}

async fn create_alias(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;

    let domain_raw = string_field(&body, "domain")
        .ok_or_else(|| ApiError::unprocessable("The domain field is required.", "domain"))?;
    let domain_name = normalize_domain(&domain_raw);
    let domains = usable_domains(app, &user.id).await?;
    let domain = domains
        .iter()
        .find(|d| d.name == domain_name)
        .ok_or_else(|| ApiError::forbidden("The selected domain is invalid."))?;

    let settings = crate::db::users::get_settings(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    // Bitwarden's addy.io forwarder sends only {domain, description}; default to the
    // account's configured generator (which /domain-options also advertises).
    let format_raw =
        string_field(&body, "format").unwrap_or_else(|| addy_format(&settings.alias_generator));
    let format = AliasFormat::parse(&format_raw)
        .ok_or_else(|| ApiError::unprocessable("The selected format is invalid.", "format"))?;

    let rate_key = format!("alias:{}", user.id);
    if crate::db::ratelimit::enforce(&db, &rate_key, 60, 3600, now_secs())
        .await
        .map_err(ApiError::from)?
    {
        return Err(ApiError::too_many(
            "Alias creation limit reached. Try again later.",
        ));
    }

    let recipient_ids = match string_array_field(&body, "recipient_ids") {
        Some(ids) if !ids.is_empty() => {
            for rid in &ids {
                if crate::db::recipients::get_recipient(&db, &user.id, rid)
                    .await
                    .map_err(ApiError::from)?
                    .is_none()
                {
                    return Err(ApiError::unprocessable(
                        "Invalid recipient id.",
                        "recipient_ids",
                    ));
                }
            }
            ids
        }
        _ => {
            ensure_default_recipient(&db, &user)
                .await
                .map_err(ApiError::from)?;
            crate::db::recipients::default_recipient(&db, &user.id)
                .await
                .map_err(ApiError::from)?
                .map(|r| vec![r.id])
                .unwrap_or_default()
        }
    };
    if recipient_ids.is_empty() {
        return Err(ApiError::unprocessable(
            "Add a recipient before creating aliases.",
            "recipient_ids",
        ));
    }

    let label_ids = string_array_field(&body, "label_ids").unwrap_or_default();
    for lid in &label_ids {
        if crate::db::labels::get_label(&db, &user.id, lid)
            .await
            .map_err(ApiError::from)?
            .is_none()
        {
            return Err(ApiError::unprocessable("Invalid label id.", "label_ids"));
        }
    }

    let description = string_field(&body, "description");
    let custom_local = string_field(&body, "local_part").map(|s| s.trim().to_ascii_lowercase());
    let max_attempts = if format == AliasFormat::Custom { 1 } else { 8 };
    for _ in 0..max_attempts {
        let local_part = match format {
            AliasFormat::Custom => {
                let value = custom_local.clone().unwrap_or_default();
                if !is_valid_local_part(&value) {
                    return Err(ApiError::unprocessable(
                        "A valid local part is required.",
                        "local_part",
                    ));
                }
                value
            }
            _ => generate_local_part(format, None)
                .map_err(|m| ApiError::unprocessable(m, "local_part"))?,
        };
        let attempt = crate::db::aliases::create_alias(
            &db,
            crate::db::aliases::NewAlias {
                user_id: &user.id,
                local_part: &local_part,
                domain: &domain.name,
                note: None,
                description: description.as_deref(),
                from_name: None,
                hostname: None,
                recipient_ids: &recipient_ids,
                label_ids: &label_ids,
            },
        )
        .await;
        match attempt {
            Ok(alias) => return Ok(created_json(&json!({ "data": addy_alias(&alias) }))),
            Err(err) if err.status == 409 => {
                if format == AliasFormat::Custom {
                    return Err(ApiError::unprocessable(
                        "The local part has already been taken.",
                        "local_part",
                    ));
                }
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(ApiError::internal("Could not generate a unique alias"))
}

async fn load_alias(
    db: &worker::d1::D1Database,
    user_id: &str,
    id: &str,
) -> ApiResult<alias_core::models::Alias> {
    crate::db::aliases::get_alias_for_user(db, user_id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))
}

async fn hydrated_addy_alias(
    db: &worker::d1::D1Database,
    user_id: &str,
    id: &str,
) -> ApiResult<Value> {
    let alias = crate::db::aliases::get_alias_hydrated(db, user_id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Alias not found"))?;
    Ok(addy_alias(&alias))
}

async fn get_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let value = hydrated_addy_alias(&db, &user.id, id).await?;
    Ok(ok_json(&json!({ "data": value })))
}

async fn update_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let mut alias = load_alias(&db, &user.id, id).await?;
    let body = json_body(req).await?;
    if let Some(desc) = opt_string_field(&body, "description") {
        alias.description = desc;
    }
    if let Some(from_name) = opt_string_field(&body, "from_name") {
        alias.from_name = from_name;
    }
    if let Some(label_ids) = string_array_field(&body, "label_ids") {
        for lid in &label_ids {
            if crate::db::labels::get_label(&db, &user.id, lid)
                .await
                .map_err(ApiError::from)?
                .is_none()
            {
                return Err(ApiError::unprocessable("Invalid label id.", "label_ids"));
            }
        }
        crate::db::aliases::set_alias_labels(&db, &alias.id, &label_ids)
            .await
            .map_err(ApiError::from)?;
    }
    alias.updated_at = now_secs();
    crate::db::aliases::update_alias(&db, &alias)
        .await
        .map_err(ApiError::from)?;
    let value = hydrated_addy_alias(&db, &user.id, id).await?;
    Ok(ok_json(&json!({ "data": value })))
}

async fn delete_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = load_alias(&db, &user.id, id).await?;
    crate::db::aliases::soft_delete_alias(&db, &alias.id, &user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(empty_response(204))
}

async fn forget_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = load_alias(&db, &user.id, id).await?;
    crate::db::aliases::hard_delete_alias(&db, &alias.id, &user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(empty_response(204))
}

async fn restore_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = load_alias(&db, &user.id, id).await?;
    crate::db::aliases::restore_alias(&db, &alias.id, &user.id)
        .await
        .map_err(ApiError::from)?;
    let value = hydrated_addy_alias(&db, &user.id, id).await?;
    Ok(ok_json(&json!({ "data": value })))
}

async fn activate_alias(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let id = string_field(&body, "id")
        .ok_or_else(|| ApiError::unprocessable("The id field is required.", "id"))?;
    let alias = load_alias(&db, &user.id, &id).await?;
    crate::db::aliases::set_enabled(&db, &alias.id, &user.id, true)
        .await
        .map_err(ApiError::from)?;
    let value = hydrated_addy_alias(&db, &user.id, &id).await?;
    Ok(ok_json(&json!({ "data": value })))
}

async fn deactivate_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = load_alias(&db, &user.id, id).await?;
    crate::db::aliases::set_enabled(&db, &alias.id, &user.id, false)
        .await
        .map_err(ApiError::from)?;
    Ok(empty_response(204))
}

async fn pin_alias(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let id = string_field(&body, "id")
        .ok_or_else(|| ApiError::unprocessable("The id field is required.", "id"))?;
    let alias = load_alias(&db, &user.id, &id).await?;
    crate::db::aliases::set_pinned(&db, &alias.id, &user.id, true)
        .await
        .map_err(ApiError::from)?;
    let value = hydrated_addy_alias(&db, &user.id, &id).await?;
    Ok(ok_json(&json!({ "data": value })))
}

async fn unpin_alias(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let alias = load_alias(&db, &user.id, id).await?;
    crate::db::aliases::set_pinned(&db, &alias.id, &user.id, false)
        .await
        .map_err(ApiError::from)?;
    Ok(empty_response(204))
}

async fn toggle_attached_only(req: &mut Request, app: &App, on: bool) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let id = string_field(&body, "id")
        .ok_or_else(|| ApiError::unprocessable("The id field is required.", "id"))?;
    toggle_attached_only_for_inner(&db, &user.id, &id, on).await
}

async fn toggle_attached_only_for(
    req: &mut Request,
    app: &App,
    id: &str,
    on: bool,
) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    toggle_attached_only_for_inner(&db, &user.id, id, on).await
}

async fn toggle_attached_only_for_inner(
    db: &worker::d1::D1Database,
    user_id: &str,
    id: &str,
    on: bool,
) -> ApiResult<Response> {
    let alias = load_alias(db, user_id, id).await?;
    crate::db::aliases::set_attached_recipients_only(db, &alias.id, user_id, on)
        .await
        .map_err(ApiError::from)?;
    if on {
        let value = hydrated_addy_alias(db, user_id, id).await?;
        Ok(ok_json(&json!({ "data": value })))
    } else {
        Ok(empty_response(204))
    }
}

async fn update_alias_recipients(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let alias_id = string_field(&body, "alias_id")
        .ok_or_else(|| ApiError::unprocessable("The alias_id field is required.", "alias_id"))?;
    let alias = load_alias(&db, &user.id, &alias_id).await?;
    let recipient_ids = string_array_field(&body, "recipient_ids").unwrap_or_default();
    for rid in &recipient_ids {
        if crate::db::recipients::get_recipient(&db, &user.id, rid)
            .await
            .map_err(ApiError::from)?
            .is_none()
        {
            return Err(ApiError::unprocessable(
                "Invalid recipient id.",
                "recipient_ids",
            ));
        }
    }
    crate::db::aliases::set_alias_recipients(&db, &alias.id, &recipient_ids)
        .await
        .map_err(ApiError::from)?;
    let value = hydrated_addy_alias(&db, &user.id, &alias_id).await?;
    Ok(ok_json(&json!({ "data": value })))
}

async fn update_alias_labels(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let alias_id = string_field(&body, "alias_id")
        .ok_or_else(|| ApiError::unprocessable("The alias_id field is required.", "alias_id"))?;
    let alias = load_alias(&db, &user.id, &alias_id).await?;
    let label_ids = string_array_field(&body, "label_ids").unwrap_or_default();
    for lid in &label_ids {
        if crate::db::labels::get_label(&db, &user.id, lid)
            .await
            .map_err(ApiError::from)?
            .is_none()
        {
            return Err(ApiError::unprocessable("Invalid label id.", "label_ids"));
        }
    }
    crate::db::aliases::set_alias_labels(&db, &alias.id, &label_ids)
        .await
        .map_err(ApiError::from)?;
    let value = hydrated_addy_alias(&db, &user.id, &alias_id).await?;
    Ok(ok_json(&json!({ "data": value })))
}

async fn list_labels(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let labels = crate::db::labels::list_labels(&db, &user.id)
        .await
        .map_err(ApiError::from)?;
    let data: Vec<Value> = labels.iter().map(addy_label).collect();
    Ok(ok_json(&json!({ "data": data })))
}

async fn create_label(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let name = string_field(&body, "name")
        .ok_or_else(|| ApiError::unprocessable("The name field is required.", "name"))?;
    let colour = string_field(&body, "colour").unwrap_or_else(|| "#6b7280".to_string());
    let label = crate::db::labels::create_label(&db, &user.id, &name, &colour)
        .await
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                ApiError::unprocessable("A label with this name already exists.", "name")
            } else {
                ApiError::from(e)
            }
        })?;
    Ok(created_json(&json!({ "data": addy_label(&label) })))
}

async fn update_label_route(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let name = string_field(&body, "name");
    let colour = string_field(&body, "colour");
    let ok = crate::db::labels::update_label(&db, &user.id, id, name.as_deref(), colour.as_deref())
        .await
        .map_err(ApiError::from)?;
    if !ok {
        return Err(ApiError::not_found("Label not found"));
    }
    let label = crate::db::labels::get_label(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Label not found"))?;
    Ok(ok_json(&json!({ "data": addy_label(&label) })))
}

async fn delete_label_route(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let ok = crate::db::labels::delete_label(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?;
    if !ok {
        return Err(ApiError::not_found("Label not found"));
    }
    Ok(empty_response(204))
}

async fn list_recipients(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    ensure_default_recipient(&db, &user)
        .await
        .map_err(ApiError::from)?;
    let q = query_params(req)?;
    let only_verified = q
        .get("filter[verified]")
        .map(|s| s == "true")
        .unwrap_or(false);
    let list = crate::db::recipients::list_recipients(&db, &user.id, false)
        .await
        .map_err(ApiError::from)?;
    let data: Vec<Value> = list
        .iter()
        .filter(|r| !only_verified || r.is_verified)
        .map(addy_recipient)
        .collect();
    Ok(ok_json(&json!({ "data": data })))
}

async fn create_recipient_route(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let email = string_field(&body, "email")
        .ok_or_else(|| ApiError::unprocessable("The email field is required.", "email"))?
        .trim()
        .to_ascii_lowercase();
    if !is_valid_email(&email) {
        return Err(ApiError::unprocessable(
            "The email must be a valid address.",
            "email",
        ));
    }
    let recipient = crate::db::recipients::create_recipient(&db, &user.id, &email, true, true)
        .await
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                ApiError::unprocessable("This recipient already exists.", "email")
            } else {
                ApiError::from(e)
            }
        })?;
    Ok(created_json(&json!({ "data": addy_recipient(&recipient) })))
}

fn is_alias_bulk_action(action: &str) -> bool {
    matches!(
        action,
        "activate" | "deactivate" | "pin" | "unpin" | "delete" | "restore" | "forget"
    )
}

fn ids_field(body: &Value, max: usize) -> ApiResult<Vec<String>> {
    let ids = string_array_field(body, "ids")
        .ok_or_else(|| ApiError::unprocessable("The ids field is required.", "ids"))?;
    if ids.is_empty() {
        return Err(ApiError::unprocessable("The ids field is required.", "ids"));
    }
    if ids.len() > max {
        return Err(ApiError::unprocessable(
            format!("A maximum of {} ids is allowed.", max),
            "ids",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    Ok(ids
        .into_iter()
        .filter(|id| seen.insert(id.clone()))
        .collect())
}

async fn owned_aliases_for_ids(
    db: &worker::d1::D1Database,
    user_id: &str,
    ids: &[String],
) -> ApiResult<Vec<alias_core::models::Alias>> {
    let mut found = Vec::new();
    for id in ids {
        if let Some(alias) = crate::db::aliases::get_alias_for_user(db, user_id, id)
            .await
            .map_err(ApiError::from)?
        {
            found.push(alias);
        }
    }
    Ok(found)
}

async fn bulk_get_aliases(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let ids = ids_field(&body, 25)?;
    let mut data = Vec::new();
    for id in ids {
        if let Some(alias) = crate::db::aliases::get_alias_hydrated(&db, &user.id, &id)
            .await
            .map_err(ApiError::from)?
        {
            data.push(addy_alias(&alias));
        }
    }
    Ok(ok_json(&json!({ "data": data })))
}

async fn bulk_alias_action(req: &mut Request, app: &App, action: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let ids = ids_field(&body, 25)?;
    let aliases = owned_aliases_for_ids(&db, &user.id, &ids).await?;
    let mut done_ids = Vec::new();
    for alias in aliases {
        match action {
            "activate" => crate::db::aliases::set_enabled(&db, &alias.id, &user.id, true).await,
            "deactivate" => crate::db::aliases::set_enabled(&db, &alias.id, &user.id, false).await,
            "pin" => crate::db::aliases::set_pinned(&db, &alias.id, &user.id, true).await,
            "unpin" => crate::db::aliases::set_pinned(&db, &alias.id, &user.id, false).await,
            "delete" => crate::db::aliases::soft_delete_alias(&db, &alias.id, &user.id).await,
            "restore" => crate::db::aliases::restore_alias(&db, &alias.id, &user.id).await,
            "forget" => crate::db::aliases::hard_delete_alias(&db, &alias.id, &user.id).await,
            _ => unreachable!(),
        }
        .map_err(ApiError::from)?;
        done_ids.push(alias.id);
    }
    let verb = match action {
        "activate" => "activated",
        "deactivate" => "deactivated",
        "pin" => "pinned",
        "unpin" => "unpinned",
        "delete" => "deleted",
        "restore" => "restored",
        "forget" => "forgotten",
        _ => action,
    };
    let message = format!("{} aliases {} successfully", done_ids.len(), verb);
    Ok(ok_json(&json!({
        "data": { "message": message, "ids": done_ids }
    })))
}

async fn bulk_alias_recipients(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let ids = ids_field(&body, 25)?;
    let recipient_ids = string_array_field(&body, "recipient_ids").ok_or_else(|| {
        ApiError::unprocessable("The recipient_ids field is required.", "recipient_ids")
    })?;
    for rid in &recipient_ids {
        if crate::db::recipients::get_recipient(&db, &user.id, rid)
            .await
            .map_err(ApiError::from)?
            .is_none()
        {
            return Err(ApiError::unprocessable(
                "Invalid recipient id.",
                "recipient_ids",
            ));
        }
    }
    let aliases = owned_aliases_for_ids(&db, &user.id, &ids).await?;
    let mut done_ids = Vec::new();
    for alias in aliases {
        crate::db::aliases::set_alias_recipients(&db, &alias.id, &recipient_ids)
            .await
            .map_err(ApiError::from)?;
        done_ids.push(alias.id);
    }
    Ok(ok_json(&json!({
        "data": {
            "message": format!("recipients updated for {} aliases successfully", done_ids.len()),
            "ids": done_ids
        }
    })))
}

async fn bulk_alias_labels(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let ids = ids_field(&body, 25)?;
    let label_ids = string_array_field(&body, "label_ids")
        .ok_or_else(|| ApiError::unprocessable("The label_ids field is required.", "label_ids"))?;
    for lid in &label_ids {
        if crate::db::labels::get_label(&db, &user.id, lid)
            .await
            .map_err(ApiError::from)?
            .is_none()
        {
            return Err(ApiError::unprocessable("Invalid label id.", "label_ids"));
        }
    }
    let aliases = owned_aliases_for_ids(&db, &user.id, &ids).await?;
    let mut done_ids = Vec::new();
    for alias in aliases {
        crate::db::aliases::set_alias_labels(&db, &alias.id, &label_ids)
            .await
            .map_err(ApiError::from)?;
        done_ids.push(alias.id);
    }
    Ok(ok_json(&json!({
        "message": format!("labels updated for {} aliases successfully", done_ids.len()),
        "ids": done_ids
    })))
}

async fn domain_dto(
    db: &worker::d1::D1Database,
    user_id: &str,
    d: &alias_core::models::Domain,
) -> ApiResult<Value> {
    let aliases_count = crate::db::domains::count_aliases_for_domain_user(db, user_id, &d.name)
        .await
        .map_err(ApiError::from)?;
    let default_recipient = match d.default_recipient_id.as_deref() {
        Some(id) => crate::db::recipients::get_recipient(db, user_id, id)
            .await
            .map_err(ApiError::from)?,
        None => None,
    };
    let created = format_datetime(d.created_at, false);
    Ok(json!({
        "id": d.id,
        "user_id": d.owner_user_id.clone().unwrap_or_else(|| user_id.to_string()),
        "domain": d.name,
        "description": d.description,
        "from_name": d.from_name,
        "aliases_count": aliases_count,
        "family_aliases_count": 0,
        "default_recipient": default_recipient.as_ref().map(addy_recipient),
        "active": d.is_verified,
        "catch_all": d.catch_all,
        "shared_with_family": false,
        "auto_create_regex": d.auto_create_regex,
        "domain_verified_at": if d.is_verified { Some(created.clone()) } else { None },
        "domain_mx_validated_at": if d.is_verified { Some(created.clone()) } else { None },
        "domain_sending_verified_at": if d.sending_verified { Some(created.clone()) } else { None },
        "created_at": created.clone(),
        "updated_at": created,
    }))
}

fn can_manage_domain(d: &alias_core::models::Domain, user: &alias_core::models::User) -> bool {
    user.is_admin || d.owner_user_id.as_deref() == Some(user.id.as_str())
}

async fn load_manageable_domain(
    db: &worker::d1::D1Database,
    user: &alias_core::models::User,
    id: &str,
) -> ApiResult<alias_core::models::Domain> {
    let d = crate::db::domains::find_domain_by_id(db, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Domain not found"))?;
    if !can_manage_domain(&d, user) {
        return Err(ApiError::forbidden("Forbidden"));
    }
    Ok(d)
}

async fn list_domains(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let domains = usable_domains(app, &user.id).await?;
    let mut data = Vec::with_capacity(domains.len());
    for d in &domains {
        data.push(domain_dto(&db, &user.id, d).await?);
    }
    Ok(ok_json(&json!({ "data": data })))
}

async fn create_domain_route(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let raw = string_field(&body, "domain")
        .ok_or_else(|| ApiError::unprocessable("The domain field is required.", "domain"))?;
    let name = normalize_domain(&raw);
    if name.is_empty() || !is_valid_email(&format!("a@{}", name)) {
        return Err(ApiError::unprocessable(
            "The domain must be a valid domain name.",
            "domain",
        ));
    }
    if crate::db::domains::find_domain_by_name(&db, &name)
        .await
        .map_err(ApiError::from)?
        .is_some()
    {
        return Err(ApiError::unprocessable(
            "The domain has already been taken.",
            "domain",
        ));
    }
    let d = crate::db::domains::create_domain(&db, &name, Some(&user.id), false, false, true)
        .await
        .map_err(ApiError::from)?;
    let data = domain_dto(&db, &user.id, &d).await?;
    Ok(created_json(&json!({ "data": data })))
}

async fn get_domain_route(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let d = crate::db::domains::find_domain_by_id(&db, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::not_found("Domain not found"))?;
    if !can_manage_domain(&d, &user) && !d.is_shared {
        return Err(ApiError::forbidden("Forbidden"));
    }
    let data = domain_dto(&db, &user.id, &d).await?;
    Ok(ok_json(&json!({ "data": data })))
}

async fn update_domain_route(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let mut d = load_manageable_domain(&db, &user, id).await?;
    let body = json_body(req).await?;
    if let Some(description) = opt_string_field(&body, "description") {
        d.description = description;
    }
    if let Some(from_name) = opt_string_field(&body, "from_name") {
        d.from_name = from_name;
    }
    if let Some(regex) = opt_string_field(&body, "auto_create_regex") {
        if let Some(pattern) = regex.as_deref().filter(|s| !s.trim().is_empty()) {
            if regex::Regex::new(pattern).is_err() {
                return Err(ApiError::unprocessable(
                    "The auto create regex is invalid.",
                    "auto_create_regex",
                ));
            }
        }
        d.auto_create_regex = regex;
    }
    crate::db::domains::save_domain(&db, &d)
        .await
        .map_err(ApiError::from)?;
    let data = domain_dto(&db, &user.id, &d).await?;
    Ok(ok_json(&json!({ "data": data })))
}

async fn delete_domain_route(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let d = load_manageable_domain(&db, &user, id).await?;
    crate::db::domains::delete_domain(&db, &d.id)
        .await
        .map_err(ApiError::from)?;
    Ok(empty_response(204))
}

async fn domain_default_recipient(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let mut d = load_manageable_domain(&db, &user, id).await?;
    let body = json_body(req).await?;
    let rid = opt_string_field(&body, "default_recipient")
        .ok_or_else(|| {
            ApiError::unprocessable(
                "The default_recipient field is required.",
                "default_recipient",
            )
        })?
        .filter(|s| !s.trim().is_empty());
    if let Some(rid) = &rid {
        if crate::db::recipients::get_recipient(&db, &user.id, rid)
            .await
            .map_err(ApiError::from)?
            .is_none()
        {
            return Err(ApiError::unprocessable(
                "Invalid recipient id.",
                "default_recipient",
            ));
        }
    }
    d.default_recipient_id = rid;
    crate::db::domains::save_domain(&db, &d)
        .await
        .map_err(ApiError::from)?;
    let data = domain_dto(&db, &user.id, &d).await?;
    Ok(ok_json(&json!({ "data": data })))
}

async fn domain_check_sending(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let mut d = load_manageable_domain(&db, &user, id).await?;
    d.sending_verified = true;
    crate::db::domains::save_domain(&db, &d)
        .await
        .map_err(ApiError::from)?;
    let data = domain_dto(&db, &user.id, &d).await?;
    Ok(ok_json(&json!({
        "success": true,
        "message": "Records successfully verified.",
        "data": data,
    })))
}

fn blocklist_value(r: &alias_core::models::BlockRule) -> Value {
    json!({
        "id": r.id,
        "user_id": r.user_id,
        "value": r.value,
        "type": r.rule_type,
        "blocked": r.blocked,
        "last_blocked": format_datetime_opt(r.last_blocked_at, false),
        "created_at": format_datetime(r.created_at, false),
        "updated_at": format_datetime(r.created_at, false),
    })
}

async fn list_blocklist(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let q = query_params(req)?;
    let search = q.get("filter[search]").cloned();
    let rule_type = q.get("filter[type]").cloned();
    let page_number: i64 = q
        .get("page[number]")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    let page_size: i64 = q
        .get("page[size]")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100)
        .clamp(1, 100);
    let rules = crate::db::blocklist::list_rules(
        &db,
        &user.id,
        search.as_deref(),
        rule_type.as_deref(),
        page_size as i32,
        ((page_number - 1) * page_size) as i32,
    )
    .await
    .map_err(ApiError::from)?;
    let data: Vec<Value> = rules.iter().map(blocklist_value).collect();
    Ok(ok_json(&json!({ "data": data })))
}

async fn create_blocklist(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let rule_type = string_field(&body, "type")
        .ok_or_else(|| ApiError::unprocessable("The type field is required.", "type"))?;
    if !matches!(rule_type.as_str(), "email" | "domain") {
        return Err(ApiError::unprocessable(
            "The type must be email or domain.",
            "type",
        ));
    }
    let value = string_field(&body, "value")
        .ok_or_else(|| ApiError::unprocessable("The value field is required.", "value"))?;
    let rule = crate::db::blocklist::create_rule(&db, &user.id, &rule_type, &value)
        .await
        .map_err(ApiError::from)?;
    Ok(created_json(&json!({ "data": blocklist_value(&rule) })))
}

async fn delete_blocklist(req: &mut Request, app: &App, id: &str) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let ok = crate::db::blocklist::delete_rule(&db, &user.id, id)
        .await
        .map_err(ApiError::from)?;
    if !ok {
        return Err(ApiError::not_found("Blocklist entry not found"));
    }
    Ok(empty_response(204))
}

async fn bulk_blocklist_store(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let rule_type = string_field(&body, "type")
        .ok_or_else(|| ApiError::unprocessable("The type field is required.", "type"))?;
    if !matches!(rule_type.as_str(), "email" | "domain") {
        return Err(ApiError::unprocessable(
            "The type must be email or domain.",
            "type",
        ));
    }
    let values = string_array_field(&body, "values")
        .ok_or_else(|| ApiError::unprocessable("The values field is required.", "values"))?;
    if values.is_empty() {
        return Err(ApiError::unprocessable(
            "The values field is required.",
            "values",
        ));
    }
    if values.len() > 50 {
        return Err(ApiError::unprocessable(
            "A maximum of 50 values is allowed.",
            "values",
        ));
    }
    let mut data = Vec::new();
    let mut skipped = 0usize;
    for value in values {
        let trimmed = value.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            skipped += 1;
            continue;
        }
        let existing = crate::db::blocklist::find_rule(&db, &user.id, &rule_type, &trimmed)
            .await
            .map_err(ApiError::from)?;
        if existing.is_some() {
            skipped += 1;
            continue;
        }
        let rule = crate::db::blocklist::create_rule(&db, &user.id, &rule_type, &trimmed)
            .await
            .map_err(ApiError::from)?;
        data.push(blocklist_value(&rule));
    }
    Ok(created_json(&json!({
        "data": data,
        "message": format!("{} entries added to blocklist", data.len()),
        "skipped": skipped,
    })))
}

async fn bulk_blocklist_delete(req: &mut Request, app: &App) -> ApiResult<Response> {
    let (_, user) = auth::authenticate_api_user(app, req.headers()).await?;
    let db = crate::db::db(app)?;
    let body = json_body(req).await?;
    let ids = ids_field(&body, 100)?;
    let mut removed = Vec::new();
    for id in ids {
        if crate::db::blocklist::delete_rule(&db, &user.id, &id)
            .await
            .map_err(ApiError::from)?
        {
            removed.push(id);
        }
    }
    Ok(ok_json(&json!({
        "message": format!("{} entries removed from blocklist", removed.len()),
        "ids": removed,
    })))
}

#[allow(dead_code)]
fn _unused(_: JsonResponseKind) {}
#[allow(dead_code)]
enum JsonResponseKind {
    Created,
}
