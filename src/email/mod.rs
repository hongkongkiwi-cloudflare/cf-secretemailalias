use alias_core::email_parse as parse;
use alias_core::email_rewrite::{self as rewrite, build_raw_mime};

pub mod send;

use crate::archive::{maybe_archive, ArchivePayload};
use crate::config::{App, ProviderKind};
use crate::db;
use alias_core::alias_gen::is_valid_local_part;
use alias_core::email_rules::{
    is_valid_email, parse_addy_send_local, parse_simplelogin_reply_local, reply_address,
    split_plus_tag,
};
use alias_core::models::{Alias, Contact, Domain, Recipient, User};
use alias_core::util::{now_secs, random_alphanumeric, sha256_hex};
use worker::{Context, Env, ForwardableEmailMessage};

#[allow(clippy::large_enum_variant)]
enum Resolved {
    Forward(Alias),
    Reply {
        alias: Alias,
        contact: Option<Contact>,
        target_email: String,
        require_dmarc: bool,
    },
}

pub async fn handle_inbound(
    message: ForwardableEmailMessage,
    env: Env,
    _ctx: Context,
) -> worker::Result<()> {
    let raw = message.raw_bytes().await?;
    if raw.len() > 25 * 1024 * 1024 {
        message.set_reject("Message too large");
        return Ok(());
    }

    let parsed = match parse::parse_email(&raw) {
        Some(p) => p,
        None => {
            message.set_reject("Unable to parse message");
            return Ok(());
        }
    };

    let raw_to = message.to().trim().to_string();
    let envelope_to = raw_to.to_ascii_lowercase();
    let sender_email = if is_valid_email(&parsed.from_email) {
        parsed.from_email.clone()
    } else {
        message.from().trim().to_ascii_lowercase()
    };
    if !is_valid_email(&sender_email) {
        message.set_reject("Invalid sender");
        return Ok(());
    }
    let Some((raw_local, raw_domain)) = raw_to.rsplit_once('@') else {
        message.set_reject("Invalid recipient");
        return Ok(());
    };
    let rcpt_domain = raw_domain.to_ascii_lowercase();
    let local_lower = raw_local.to_ascii_lowercase();
    let local = local_lower.as_str();

    let app = App::new(env);
    let db = app.env.d1("DB")?;
    let now = now_secs();
    let dedupe_key = parsed
        .message_id
        .as_ref()
        .map(|mid| sha256_hex(format!("{}|{}", raw_to, mid).as_bytes()));
    if let Some(key) = &dedupe_key {
        if db::dedupe::is_processed(&db, key).await? {
            return Ok(());
        }
    }

    let mut resolved: Option<Resolved> = None;

    if let Some(alias) = db::aliases::find_alias_by_email(&db, &envelope_to).await? {
        resolved = Some(Resolved::Forward(alias));
    } else if let Some(token) = parse_simplelogin_reply_local(raw_local) {
        if let Some(contact) = db::contacts::get_contact_by_token(&db, &token).await? {
            if let Some(alias) = db::aliases::find_alias_by_id(&db, &contact.alias_id).await? {
                let target = contact.email.clone();
                resolved = Some(Resolved::Reply {
                    alias,
                    contact: Some(contact),
                    target_email: target,
                    require_dmarc: false,
                });
            }
        }
    } else if let Some(parts) = parse_addy_send_local(raw_local) {
        let alias_email = format!("{}@{}", parts.alias_local, rcpt_domain);
        if let Some(alias) = db::aliases::find_alias_by_email(&db, &alias_email).await? {
            resolved = Some(Resolved::Reply {
                alias,
                contact: None,
                target_email: parts.target_email,
                require_dmarc: true,
            });
        }
    } else if let Some((base_local, _tag)) = split_plus_tag(local) {
        // Plus-addressing tag on a normal alias: `alias+tag@domain` routes like `alias@domain`.
        let base_email = format!("{}@{}", base_local, rcpt_domain);
        if let Some(alias) = db::aliases::find_alias_by_email(&db, &base_email).await? {
            resolved = Some(Resolved::Forward(alias));
        }
    }

    if resolved.is_none() {
        if let Some(domain) = db::domains::find_domain_by_name(&db, &rcpt_domain).await? {
            let regex_match = domain
                .auto_create_regex
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .and_then(|p| regex::Regex::new(p).ok())
                .map(|re| re.is_match(local))
                .unwrap_or(false);
            if (domain.auto_create || regex_match) && is_valid_local_part(local) {
                if let Some(owner) = owner_for_domain(&db, &domain).await? {
                    let configured = match domain.default_recipient_id.as_deref() {
                        Some(rid) => db::recipients::get_recipient(&db, &owner.id, rid).await?,
                        None => None,
                    };
                    let recip = match configured {
                        Some(r) => Some(r),
                        None => ensure_recipient(&db, &owner).await?,
                    };
                    if let Some(recip) = recip {
                        let recipient_ids = vec![recip.id.clone()];
                        let attempt = db::aliases::create_alias(
                            &db,
                            db::aliases::NewAlias {
                                user_id: &owner.id,
                                local_part: local,
                                domain: &domain.name,
                                note: Some("Auto-created"),
                                description: None,
                                from_name: None,
                                hostname: None,
                                recipient_ids: &recipient_ids,
                                label_ids: &[],
                            },
                        )
                        .await;
                        match attempt {
                            Ok(alias) => resolved = Some(Resolved::Forward(alias)),
                            Err(err) if err.status == 409 => {
                                if let Some(alias) =
                                    db::aliases::find_alias_by_email(&db, &envelope_to).await?
                                {
                                    resolved = Some(Resolved::Forward(alias));
                                }
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        }
    }

    let Some(resolved) = resolved else {
        message.set_reject("No such recipient");
        return Ok(());
    };

    match resolved {
        Resolved::Forward(alias) => {
            if !alias.enabled || alias.deleted_at.is_some() {
                message.set_reject("No such recipient");
                return Ok(());
            }

            if let Some(rule) =
                db::blocklist::find_matching_rule(&db, &alias.user_id, &sender_email).await?
            {
                db::blocklist::mark_blocked(&db, &rule.id, now).await?;
                db::aliases::record_block(&db, &alias.id, now).await?;
                db::activities::insert_activity(
                    &db,
                    Some(&alias.id),
                    None,
                    "block",
                    &sender_email,
                    &envelope_to,
                    None,
                    now,
                )
                .await?;
                if let Some(key) = &dedupe_key {
                    db::dedupe::mark_processed(&db, key, now).await?;
                }
                return Ok(());
            }

            let (contact, _) = db::contacts::create_contact(
                &db,
                &alias.id,
                &alias.user_id,
                &sender_email,
                parsed.from_name.as_deref(),
            )
            .await?;

            if contact.block_forward {
                db::aliases::record_block(&db, &alias.id, now).await?;
                db::activities::insert_activity(
                    &db,
                    Some(&alias.id),
                    Some(&contact.id),
                    "block",
                    &sender_email,
                    &envelope_to,
                    None,
                    now,
                )
                .await?;
                if let Some(key) = &dedupe_key {
                    db::dedupe::mark_processed(&db, key, now).await?;
                }
                return Ok(());
            }

            let mut destinations: Vec<(String, Option<String>)> =
                db::recipients::recipients_for_alias(&db, &alias.id)
                    .await?
                    .into_iter()
                    .map(|r| (r.email.to_ascii_lowercase(), r.pgp_public_key))
                    .collect();
            if destinations.is_empty() {
                if let Some(dr) = db::recipients::default_recipient(&db, &alias.user_id).await? {
                    destinations.push((dr.email.to_ascii_lowercase(), dr.pgp_public_key));
                }
            }
            if destinations.is_empty() {
                if let Some(owner) = db::users::find_user_by_id(&db, &alias.user_id).await? {
                    destinations.push((owner.email.to_ascii_lowercase(), None));
                }
            }
            destinations.sort_by(|a, b| a.0.cmp(&b.0));
            destinations.dedup_by(|a, b| a.0 == b.0);
            if destinations.is_empty() {
                message.set_reject("No recipient configured for this alias");
                return Ok(());
            }

            let settings = db::users::get_settings(&db, &alias.user_id).await.ok();
            let sender_format = settings
                .as_ref()
                .map(|s| s.sender_format.clone())
                .unwrap_or_else(|| "AT".to_string());
            let reverse_addr = reply_address(&contact.reverse_alias_token, &alias.domain);

            let pgp_disabled = alias.disable_pgp.unwrap_or(false);
            let mut delivered = 0usize;
            for (dest, pgp_key) in &destinations {
                let mut ok = false;
                let pgp_active = !pgp_disabled
                    && pgp_key
                        .as_deref()
                        .map(|k| !k.trim().is_empty())
                        .unwrap_or(false);
                if pgp_active {
                    if app.config.outbound_provider != ProviderKind::Cloudflare {
                        worker::console_log!(
                            "PGP requested for {} but provider {} cannot send PGP/MIME; skipping (enable Cloudflare send_email binding)",
                            dest,
                            app.config.outbound_provider.as_str()
                        );
                    } else {
                        let outbound = rewrite::build_forward_mail(
                            &parsed,
                            &alias.email,
                            &reverse_addr,
                            dest,
                            &sender_format,
                            app.config.strip_trackers,
                        );
                        let msg_id = format!("{}.{}@{}", now, random_alphanumeric(8), alias.domain);
                        match rewrite::build_pgp_mime(
                            &outbound,
                            pgp_key.as_deref().unwrap_or(""),
                            now,
                            &msg_id,
                        ) {
                            Ok(raw_pgp) => {
                                match send::send_outbound_raw(
                                    &app,
                                    &outbound.from_email,
                                    &outbound.to,
                                    &raw_pgp,
                                )
                                .await
                                {
                                    Ok(_) => ok = true,
                                    Err(err) => worker::console_log!(
                                        "PGP forward to {} failed: {}",
                                        dest,
                                        err
                                    ),
                                }
                            }
                            Err(err) => {
                                worker::console_log!("PGP encryption for {} failed: {}", dest, err)
                            }
                        }
                    }
                } else if app.config.outbound_provider == ProviderKind::None {
                    match message.forward(dest).await {
                        Ok(_) => ok = true,
                        Err(err) => worker::console_log!("forward to {} failed: {:?}", dest, err),
                    }
                } else {
                    let outbound = rewrite::build_forward_mail(
                        &parsed,
                        &alias.email,
                        &reverse_addr,
                        dest,
                        &sender_format,
                        app.config.strip_trackers,
                    );
                    match send::send_outbound(&app, &outbound).await {
                        Ok(_) => ok = true,
                        Err(err) => {
                            worker::console_log!(
                                "rewritten forward via provider failed ({}), falling back to raw forward",
                                err
                            );
                            match message.forward(dest).await {
                                Ok(_) => ok = true,
                                Err(fe) => {
                                    worker::console_log!(
                                        "fallback forward to {} failed: {:?}",
                                        dest,
                                        fe
                                    )
                                }
                            }
                        }
                    }
                }
                if ok {
                    delivered += 1;
                }
            }
            if delivered == 0 {
                return Err(worker::Error::RustError(
                    "delivery failed for all recipients".to_string(),
                ));
            }

            db::aliases::record_forward(&db, &alias.id, now).await?;
            db::activities::insert_activity(
                &db,
                Some(&alias.id),
                Some(&contact.id),
                "forward",
                &sender_email,
                destinations
                    .first()
                    .map(|(email, _)| email.as_str())
                    .unwrap_or(""),
                Some(&reverse_addr),
                now,
            )
            .await?;
            if let Some(settings) = &settings {
                maybe_archive(
                    &app,
                    settings,
                    ArchivePayload {
                        user_id: &alias.user_id,
                        alias_id: Some(&alias.id),
                        alias_email: &alias.email,
                        direction: "in",
                        action: "forward",
                        sender: &sender_email,
                        recipient: destinations
                            .first()
                            .map(|(email, _)| email.as_str())
                            .unwrap_or(""),
                        subject: Some(&parsed.subject),
                        message_id: parsed.message_id.as_deref(),
                        raw: &raw,
                        has_attachments: !parsed.attachments.is_empty(),
                    },
                )
                .await;
            }
            if let Some(key) = &dedupe_key {
                db::dedupe::mark_processed(&db, key, now).await?;
            }
            Ok(())
        }
        Resolved::Reply {
            alias,
            contact,
            target_email,
            require_dmarc,
        } => {
            if !alias.enabled || alias.deleted_at.is_some() {
                message.set_reject("No such recipient");
                return Ok(());
            }
            if require_dmarc && !parsed.dmarc_ok {
                message.set_reject("Sender authentication required");
                return Ok(());
            }
            let allowed = db::recipients::list_recipients(&db, &alias.user_id, false).await?;
            if !allowed
                .iter()
                .any(|r| r.email.eq_ignore_ascii_case(&sender_email))
            {
                message.set_reject("Sender is not allowed to send from this alias");
                return Ok(());
            }

            if let Some(rule) =
                db::blocklist::find_matching_rule(&db, &alias.user_id, &target_email).await?
            {
                db::blocklist::mark_blocked(&db, &rule.id, now).await?;
                db::aliases::record_block(&db, &alias.id, now).await?;
                db::activities::insert_activity(
                    &db,
                    Some(&alias.id),
                    contact.as_ref().map(|c| c.id.as_str()),
                    "block",
                    &sender_email,
                    &target_email,
                    None,
                    now,
                )
                .await?;
                if let Some(key) = &dedupe_key {
                    db::dedupe::mark_processed(&db, key, now).await?;
                }
                return Ok(());
            }

            let send_from = contact.is_none();
            let (contact, _) = match contact {
                Some(c) => (c, true),
                None => {
                    db::contacts::create_contact(
                        &db,
                        &alias.id,
                        &alias.user_id,
                        &target_email,
                        None,
                    )
                    .await?
                }
            };
            if contact.block_forward {
                db::aliases::record_block(&db, &alias.id, now).await?;
                db::activities::insert_activity(
                    &db,
                    Some(&alias.id),
                    Some(&contact.id),
                    "block",
                    &sender_email,
                    &target_email,
                    None,
                    now,
                )
                .await?;
                if let Some(key) = &dedupe_key {
                    db::dedupe::mark_processed(&db, key, now).await?;
                }
                return Ok(());
            }

            if !app.config.outbound_provider.can_send_arbitrary() {
                message.set_reject("Outbound replies are not configured for this instance");
                return Ok(());
            }

            let reply_mail = rewrite::build_reply_mail(
                &parsed,
                &alias.email,
                alias.from_name.as_deref(),
                &target_email,
            );
            let reply_msg_id = format!("{}.{}@{}", now, random_alphanumeric(8), alias.domain);
            let contact_pgp = if alias.disable_pgp.unwrap_or(false) {
                None
            } else {
                contact
                    .pgp_public_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|k| !k.is_empty())
            };
            let mut raw_pgp: Option<String> = None;
            let send_result = if contact_pgp.is_some() {
                if app.config.outbound_provider != ProviderKind::Cloudflare {
                    message.set_reject("PGP/MIME replies require Cloudflare Email Sending");
                    return Ok(());
                }
                match rewrite::build_pgp_mime(
                    &reply_mail,
                    contact_pgp.unwrap_or(""),
                    now,
                    &reply_msg_id,
                ) {
                    Ok(raw) => {
                        raw_pgp = Some(raw.clone());
                        send::send_outbound_raw(&app, &reply_mail.from_email, &reply_mail.to, &raw)
                            .await
                    }
                    Err(err) => Err(err),
                }
            } else {
                send::send_outbound(&app, &reply_mail).await
            };
            match send_result {
                Ok(_) => {
                    if send_from {
                        db::aliases::record_sent(&db, &alias.id, now).await?;
                    } else {
                        db::aliases::record_reply(&db, &alias.id, now).await?;
                    }
                    db::contacts::update_last_sent(&db, &contact.id, now).await?;
                    let reverse = reply_address(&contact.reverse_alias_token, &alias.domain);
                    let action = if send_from { "send" } else { "reply" };
                    db::activities::insert_activity(
                        &db,
                        Some(&alias.id),
                        Some(&contact.id),
                        action,
                        &sender_email,
                        &target_email,
                        Some(&reverse),
                        now,
                    )
                    .await?;
                    if let Ok(settings) = db::users::get_settings(&db, &alias.user_id).await {
                        let raw_out = raw_pgp.clone().unwrap_or_else(|| {
                            build_raw_mime(&reply_mail, now, &reply_msg_id).unwrap_or_default()
                        });
                        maybe_archive(
                            &app,
                            &settings,
                            ArchivePayload {
                                user_id: &alias.user_id,
                                alias_id: Some(&alias.id),
                                alias_email: &alias.email,
                                direction: "out",
                                action,
                                sender: &alias.email,
                                recipient: &target_email,
                                subject: Some(&reply_mail.subject),
                                message_id: Some(&reply_msg_id),
                                raw: raw_out.as_bytes(),
                                has_attachments: !reply_mail.attachments.is_empty(),
                            },
                        )
                        .await;
                    }
                    if let Some(key) = &dedupe_key {
                        db::dedupe::mark_processed(&db, key, now).await?;
                    }
                    Ok(())
                }
                Err(err) => {
                    worker::console_log!("outbound reply failed: {}", err);
                    // Propagate so Email Routing returns a transient 4xx and retries.
                    Err(worker::Error::RustError(format!(
                        "outbound delivery failed: {}",
                        err
                    )))
                }
            }
        }
    }
}

async fn owner_for_domain(
    db: &worker::d1::D1Database,
    domain: &Domain,
) -> worker::Result<Option<User>> {
    if let Some(owner_id) = &domain.owner_user_id {
        return db::users::find_user_by_id(db, owner_id).await;
    }
    let users = db::users::list_users(db).await?;
    Ok(users
        .iter()
        .find(|u| u.is_admin)
        .or_else(|| users.first())
        .cloned())
}

async fn ensure_recipient(
    db: &worker::d1::D1Database,
    user: &User,
) -> worker::Result<Option<Recipient>> {
    if let Some(r) = db::recipients::default_recipient(db, &user.id).await? {
        return Ok(Some(r));
    }
    if is_valid_email(&user.email) {
        let r = db::recipients::create_recipient(db, &user.id, &user.email, true, true).await?;
        return Ok(Some(r));
    }
    Ok(None)
}
