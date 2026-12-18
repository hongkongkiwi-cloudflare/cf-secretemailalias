//! Optional Cloudflare API onboarding for custom-domain zones:
//! finds/creates the zone, enables Email Routing (MX/SPF records via the
//! `/email/routing/dns` endpoint), and points the catch-all rule at this Worker.
//!
//! Requires `CLOUDFLARE_API_TOKEN` (Zone:Edit, Zone Settings:Edit, Email Routing
//! Rules:Edit, Account:Read/Zones:Edit for creating zones) plus
//! `CLOUDFLARE_ACCOUNT_ID`. Failures are returned to the admin UI; nothing here
//! runs automatically on mail delivery.

use crate::config::App;
use serde_json::{json, Value};
use worker::{Fetch, Headers, Method, Request, RequestInit};

pub struct OnboardOutcome {
    pub zone_id: String,
    pub status: String,
    pub name_servers: Vec<String>,
    pub routing_enabled: bool,
    pub catch_all_worker: bool,
}

async fn cf_call(
    app: &App,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    let token = app
        .config
        .cloudflare_api_token
        .as_deref()
        .ok_or_else(|| "CLOUDFLARE_API_TOKEN is not configured".to_string())?;
    let headers = Headers::new();
    headers
        .set("Authorization", &format!("Bearer {}", token))
        .map_err(|e| e.to_string())?;
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| e.to_string())?;
    let method_label = match method {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Patch => "PATCH",
        Method::Delete => "DELETE",
        _ => "REQUEST",
    };
    let mut init = RequestInit::new();
    init.with_method(method.clone()).with_headers(headers);
    if let Some(b) = body {
        let s = serde_json::to_string(&b).map_err(|e| e.to_string())?;
        init.with_body(Some(worker::wasm_bindgen::JsValue::from_str(&s)));
    }
    let url = format!("https://api.cloudflare.com/client/v4{}", path);
    let req = Request::new_with_init(&url, &init).map_err(|e| e.to_string())?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status_code();
    let text = resp.text().await.unwrap_or_default();
    let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let success = parsed
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !(200..300).contains(&status) || !success {
        let errors = parsed
            .get("errors")
            .cloned()
            .unwrap_or_else(|| Value::String(text.chars().take(400).collect()));
        return Err(format!(
            "Cloudflare API {} {} failed (HTTP {}): {}",
            method_label, path, status, errors
        ));
    }
    Ok(parsed)
}

fn zone_fields(zone: &Value) -> Option<(String, String, Vec<String>)> {
    let id = zone.get("id")?.as_str()?.to_string();
    let status = zone
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let name_servers = zone
        .get("name_servers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Some((id, status, name_servers))
}

async fn find_zone(app: &App, account_id: &str, name: &str) -> Result<Option<Value>, String> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("name", name);
    ser.append_pair("account.id", account_id);
    let path = format!("/zones?{}", ser.finish());
    let res = cf_call(app, Method::Get, &path, None).await?;
    Ok(res
        .get("result")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter().find(|z| {
                z.get("name")
                    .and_then(|n| n.as_str())
                    .map(|n| n.eq_ignore_ascii_case(name))
                    .unwrap_or(false)
            })
        })
        .cloned())
}

pub async fn onboard_domain(app: &App, name: &str) -> Result<OnboardOutcome, String> {
    if app.config.cloudflare_api_token.is_none() {
        return Err(
            "Cloudflare onboarding is not configured: set CLOUDFLARE_API_TOKEN".to_string(),
        );
    }
    let account_id = app.config.cloudflare_account_id.as_deref().ok_or_else(|| {
        "Cloudflare onboarding is not configured: set CLOUDFLARE_ACCOUNT_ID".to_string()
    })?;

    let zone = match find_zone(app, account_id, name).await? {
        Some(z) => z,
        None => {
            let res = cf_call(
                app,
                Method::Post,
                "/zones",
                Some(json!({
                    "name": name,
                    "account": { "id": account_id },
                    "type": "full"
                })),
            )
            .await?;
            res.get("result").cloned().unwrap_or(Value::Null)
        }
    };
    let (zone_id, status, name_servers) =
        zone_fields(&zone).ok_or_else(|| "Cloudflare API did not return a zone id".to_string())?;

    if status != "active" {
        return Ok(OnboardOutcome {
            zone_id,
            status,
            name_servers,
            routing_enabled: false,
            catch_all_worker: false,
        });
    }

    // Adds the locked MX/SPF records and enables Email Routing for the zone.
    match cf_call(
        app,
        Method::Post,
        &format!("/zones/{}/email/routing/dns", zone_id),
        None,
    )
    .await
    {
        Ok(_) => {}
        Err(err) if err.to_ascii_lowercase().contains("already") => {}
        Err(err) => return Err(err),
    }

    let catch_all = json!({
        "actions": [{ "type": "worker", "value": [app.config.worker_name.clone()] }],
        "matchers": [{ "type": "all" }],
        "enabled": true,
        "name": "Send to Worker"
    });
    cf_call(
        app,
        Method::Put,
        &format!("/zones/{}/email/routing/rules/catch_all", zone_id),
        Some(catch_all),
    )
    .await?;

    Ok(OnboardOutcome {
        zone_id,
        status,
        name_servers,
        routing_enabled: true,
        catch_all_worker: true,
    })
}
