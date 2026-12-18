use crate::config::{App, ProviderKind};
use alias_core::email_rewrite::{build_raw_mime, format_address, OutboundMail};
use alias_core::email_rules::domain_of_email;
use alias_core::util::{now_secs, random_alphanumeric};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use worker::{Fetch, Headers, Method, Request, RequestInit};

async fn send_cloudflare(app: &App, mail: &OutboundMail) -> Result<String, String> {
    let now = now_secs();
    let msg_id = format!(
        "{}.{}@{}",
        now,
        random_alphanumeric(8),
        domain_of_email(&mail.from_email).unwrap_or("localhost")
    );
    let raw = build_raw_mime(mail, now, &msg_id)?;
    let msg = worker::email::EmailMessage::new(&mail.from_email, &mail.to, &raw)
        .map_err(|e| e.to_string())?;
    let sender = app.env.send_email("EMAIL").map_err(|e| e.to_string())?;
    let result = sender.send(&msg).await.map_err(|e| e.to_string())?;
    Ok(result.message_id().to_string())
}

async fn post_json(url: &str, headers: Headers, body: &Value) -> Result<(), String> {
    let body_string = serde_json::to_string(body).map_err(|e| e.to_string())?;
    let mut init = RequestInit::new();
    let js_body = worker::wasm_bindgen::JsValue::from_str(&body_string);
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(js_body));
    let req = Request::new_with_init(url, &init).map_err(|e| e.to_string())?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status_code();
    if !(200..300).contains(&status) {
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {}: {}", status, text));
    }
    Ok(())
}

async fn send_resend(app: &App, mail: &OutboundMail) -> Result<String, String> {
    let key = app
        .config
        .resend_api_key
        .as_deref()
        .ok_or_else(|| "RESEND_API_KEY is not configured".to_string())?;
    let headers = Headers::new();
    headers
        .set("Authorization", &format!("Bearer {}", key))
        .map_err(|e| e.to_string())?;
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| e.to_string())?;

    let mut body = serde_json::Map::new();
    body.insert("from".into(), json!(format_address(mail)));
    body.insert("to".into(), json!([mail.to.clone()]));
    body.insert("subject".into(), json!(mail.subject.clone()));
    if let Some(text) = &mail.text {
        body.insert("text".into(), json!(text));
    }
    if let Some(html) = &mail.html {
        body.insert("html".into(), json!(html));
    }
    if let Some(reply_to) = &mail.reply_to {
        body.insert("reply_to".into(), json!(reply_to));
    }
    if !mail.attachments.is_empty() {
        let attachments: Vec<Value> = mail
            .attachments
            .iter()
            .map(|a| {
                let mut obj = serde_json::Map::new();
                obj.insert("filename".into(), json!(a.filename));
                obj.insert("content".into(), json!(STANDARD.encode(&a.data)));
                if let Some(cid) = &a.cid {
                    obj.insert("content_id".into(), json!(cid));
                }
                Value::Object(obj)
            })
            .collect();
        body.insert("attachments".into(), Value::Array(attachments));
    }
    post_json(
        "https://api.resend.com/emails",
        headers,
        &Value::Object(body),
    )
    .await?;
    Ok("resend".to_string())
}

async fn send_brevo(app: &App, mail: &OutboundMail) -> Result<String, String> {
    let key = app
        .config
        .brevo_api_key
        .as_deref()
        .ok_or_else(|| "BREVO_API_KEY is not configured".to_string())?;
    let headers = Headers::new();
    headers.set("api-key", key).map_err(|e| e.to_string())?;
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| e.to_string())?;

    let mut body = json!({
        "sender": {
            "email": mail.from_email,
            "name": mail.from_name.clone().unwrap_or_default(),
        },
        "to": [{ "email": mail.to }],
        "subject": mail.subject,
    });
    if let Some(text) = &mail.text {
        body["textContent"] = json!(text);
    }
    if let Some(html) = &mail.html {
        body["htmlContent"] = json!(html);
    }
    if body.get("textContent").is_none() && body.get("htmlContent").is_none() {
        body["textContent"] = json!("");
    }
    if let Some(reply_to) = &mail.reply_to {
        body["replyTo"] = json!({ "email": reply_to });
    }
    if !mail.attachments.is_empty() {
        let attachments: Vec<Value> = mail
            .attachments
            .iter()
            .map(|a| {
                json!({
                    "name": a.filename,
                    "content": STANDARD.encode(&a.data),
                })
            })
            .collect();
        body["attachment"] = Value::Array(attachments);
    }
    post_json("https://api.brevo.com/v3/smtp/email", headers, &body).await?;
    Ok("brevo".to_string())
}

/// Sends a pre-built RFC 822/MIME message. PGP/MIME requires raw MIME support,
/// which is available through the Cloudflare Email Sending binding.
pub async fn send_outbound_raw(
    app: &App,
    from: &str,
    to: &str,
    raw: &str,
) -> Result<String, String> {
    match app.config.outbound_provider {
        ProviderKind::Cloudflare => {
            let msg = worker::email::EmailMessage::new(from, to, raw)
                .map_err(|e| e.to_string())?;
            let sender = app.env.send_email("EMAIL").map_err(|e| e.to_string())?;
            let result = sender.send(&msg).await.map_err(|e| e.to_string())?;
            Ok(result.message_id().to_string())
        }
        _ => Err(
            "PGP/MIME encryption requires the Cloudflare send_email binding (OUTBOUND_PROVIDER=cloudflare)"
                .to_string(),
        ),
    }
}

pub async fn send_outbound(app: &App, mail: &OutboundMail) -> Result<String, String> {
    match app.config.outbound_provider {
        ProviderKind::Cloudflare => send_cloudflare(app, mail).await,
        ProviderKind::Resend => send_resend(app, mail).await,
        ProviderKind::Brevo => send_brevo(app, mail).await,
        ProviderKind::None => Err("No outbound provider configured".to_string()),
    }
}
