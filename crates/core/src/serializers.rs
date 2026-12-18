use crate::email_rules::reply_address;
use crate::models::{Activity, Alias, Contact, ContactRef, Domain, Label, Recipient, RecipientRef};
use crate::util::{format_datetime, format_datetime_opt};
use serde_json::{json, Value};

fn recipient_ref_value(id: &str, email: &str) -> Value {
    json!({ "id": id, "email": email })
}

fn recipient_ref_num(r: &RecipientRef) -> Value {
    json!({ "id": r.num_id.unwrap_or(0), "email": r.email })
}

pub fn simplelogin_reverse_alias_display(c: &Contact, alias_domain: &str) -> String {
    let addr = reply_address(&c.reverse_alias_token, alias_domain);
    let (local, domain) = c.email.split_once('@').unwrap_or((c.email.as_str(), ""));
    match c.name.as_deref().filter(|n| !n.trim().is_empty()) {
        Some(name) => format!("\"{} {} at {}\" <{}>", name, local, domain, addr),
        None => format!("\"{} at {}\" <{}>", local, domain, addr),
    }
}

pub fn simplelogin_alias(a: &Alias) -> Value {
    let mailboxes: Vec<Value> = a.recipients.iter().map(recipient_ref_num).collect();
    let mailbox = a
        .recipients
        .first()
        .map(recipient_ref_num)
        .unwrap_or(Value::Null);
    let latest_activity = a.latest_activity.as_ref().map(|act| {
        json!({
            "action": act.action,
            "timestamp": act.timestamp,
            "contact": act.contact.as_ref().map(|c| json!({
                "email": c.email,
                "name": c.name,
                "reverse_alias": c.reverse_alias,
            })),
        })
    });
    json!({
        "id": a.num_id.unwrap_or(0),
        "email": a.email,
        "alias": a.email,
        "name": a.from_name.clone().unwrap_or_default(),
        "enabled": a.enabled,
        "creation_date": format_datetime(a.created_at, true),
        "creation_timestamp": a.created_at,
        "note": a.note,
        "nb_block": a.nb_block,
        "nb_forward": a.nb_forward,
        "nb_reply": a.nb_reply,
        "support_pgp": a.recipients.iter().any(|r| r.pgp_public_key.is_some()),
        "disable_pgp": a.disable_pgp.unwrap_or(false),
        "mailbox": mailbox,
        "mailboxes": mailboxes,
        "latest_activity": latest_activity,
        "pinned": a.pinned,
    })
}

pub fn simplelogin_mailbox(r: &Recipient, nb_alias: i64) -> Value {
    json!({
        "id": r.num_id.unwrap_or(0),
        "email": r.email,
        "default": r.is_default,
        "creation_timestamp": r.created_at,
        "nb_alias": nb_alias,
        "verified": r.is_verified,
    })
}

pub fn simplelogin_contact(c: &Contact, alias_domain: &str) -> Value {
    let addr = reply_address(&c.reverse_alias_token, alias_domain);
    let contact_display = match c.name.as_deref().filter(|n| !n.trim().is_empty()) {
        Some(name) => format!("{} <{}>", name, c.email),
        None => c.email.clone(),
    };
    json!({
        "id": c.num_id.unwrap_or(0),
        "contact": contact_display,
        "name": c.name,
        "creation_date": format_datetime(c.created_at, true),
        "creation_timestamp": c.created_at,
        "last_email_sent_date": format_datetime_opt(c.last_email_sent_at, true),
        "last_email_sent_timestamp": c.last_email_sent_at,
        "reverse_alias": simplelogin_reverse_alias_display(c, alias_domain),
        "reverse_alias_address": addr,
        "block_forward": c.block_forward,
    })
}

pub fn simplelogin_activity(a: &Activity) -> Value {
    json!({
        "action": a.action,
        "from": a.sender,
        "to": a.recipient,
        "timestamp": a.timestamp,
        "reverse_alias": a.reverse_alias,
        "reverse_alias_address": a.reverse_alias.as_deref().and_then(extract_address),
    })
}

fn extract_address(display: &str) -> Option<String> {
    if let (Some(open), Some(close)) = (display.rfind('<'), display.rfind('>')) {
        if close > open {
            return Some(display[open + 1..close].trim().to_string());
        }
    }
    if display.contains('@') {
        Some(display.trim().to_string())
    } else {
        None
    }
}

pub fn simplelogin_domain(d: &Domain, mailboxes: &[RecipientRef], nb_alias: i64) -> Value {
    let mailboxes: Vec<Value> = mailboxes.iter().map(recipient_ref_num).collect();
    json!({
        "id": d.num_id.unwrap_or(0),
        "domain_name": d.name,
        "catch_all": d.catch_all,
        "creation_date": format_datetime(d.created_at, true),
        "creation_timestamp": d.created_at,
        "name": d.display_name,
        "is_verified": d.is_verified,
        "random_prefix_generation": d.random_prefix_generation,
        "nb_alias": nb_alias,
        "mailboxes": mailboxes,
    })
}

pub fn addy_alias(a: &Alias) -> Value {
    let active = a.enabled && a.deleted_at.is_none();
    let recipients: Vec<Value> = a
        .recipients
        .iter()
        .map(|r| recipient_ref_value(&r.id, &r.email))
        .collect();
    let labels: Vec<Value> = a.labels.iter().map(addy_label).collect();
    json!({
        "id": a.id,
        "user_id": a.user_id,
        "aliasable_id": Value::Null,
        "aliasable_type": Value::Null,
        "local_part": a.local_part,
        "extension": Value::Null,
        "domain": a.domain,
        "email": a.email,
        "active": active,
        "pinned": a.pinned,
        "description": a.description,
        "from_name": a.from_name,
        "attached_recipients_only": a.attached_recipients_only,
        "emails_forwarded": a.nb_forward,
        "emails_blocked": a.nb_block,
        "emails_replied": a.nb_reply,
        "emails_sent": a.nb_sent,
        "recipients": recipients,
        "labels": labels,
        "last_forwarded": format_datetime_opt(a.last_forwarded_at, false),
        "last_blocked": format_datetime_opt(a.last_blocked_at, false),
        "last_replied": format_datetime_opt(a.last_replied_at, false),
        "last_sent": format_datetime_opt(a.last_sent_at, false),
        "created_at": format_datetime(a.created_at, false),
        "updated_at": format_datetime(a.updated_at, false),
        "deleted_at": format_datetime_opt(a.deleted_at, false),
    })
}

pub fn addy_recipient(r: &Recipient) -> Value {
    json!({
        "id": r.id,
        "user_id": r.user_id,
        "email": r.email,
        "can_reply_send": r.can_reply_send,
        "should_encrypt": r.pgp_public_key.is_some(),
        "inline_encryption": false,
        "protected_headers": false,
        "remove_pgp_keys": true,
        "remove_pgp_signatures": true,
        "fingerprint": r.pgp_fingerprint,
        "active": r.active,
        "email_verified_at": if r.is_verified { Some(format_datetime(r.created_at, false)) } else { None },
        "default": r.is_default,
        "created_at": format_datetime(r.created_at, false),
        "updated_at": format_datetime(r.created_at, false),
    })
}

pub fn addy_label(l: &Label) -> Value {
    json!({
        "id": l.id,
        "user_id": l.user_id,
        "name": l.name,
        "colour": l.colour,
        "created_at": format_datetime(l.created_at, false),
        "updated_at": format_datetime(l.created_at, false),
    })
}

pub fn addy_contact_ref(c: &ContactRef) -> Value {
    json!({ "email": c.email, "name": c.name })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_alias() -> Alias {
        Alias {
            id: "alias-1".into(),
            num_id: Some(1),
            user_id: "user-1".into(),
            email: "hello@example.com".into(),
            local_part: "hello".into(),
            domain: "example.com".into(),
            enabled: true,
            pinned: true,
            note: Some("note".into()),
            description: Some("desc".into()),
            from_name: Some("Name".into()),
            disable_pgp: Some(false),
            attached_recipients_only: false,
            nb_block: 1,
            nb_forward: 2,
            nb_reply: 3,
            nb_sent: 4,
            last_blocked_at: Some(1586195834),
            last_forwarded_at: Some(1586195834),
            last_replied_at: None,
            last_sent_at: None,
            hostname: None,
            created_at: 1586195834,
            updated_at: 1586195834,
            deleted_at: None,
            recipients: vec![crate::models::RecipientRef {
                id: "r1".into(),
                num_id: Some(10),
                email: "me@example.net".into(),
                pgp_public_key: None,
                pgp_fingerprint: None,
            }],
            labels: vec![Label {
                id: "l1".into(),
                user_id: "user-1".into(),
                name: "shopping".into(),
                colour: "#fff".into(),
                created_at: 1586195834,
            }],
            latest_activity: None,
        }
    }

    #[test]
    fn simplelogin_alias_shape() {
        let v = simplelogin_alias(&sample_alias());
        assert_eq!(v["email"], "hello@example.com");
        assert_eq!(v["alias"], "hello@example.com");
        assert_eq!(v["enabled"], true);
        assert_eq!(v["creation_date"], "2020-04-06 17:57:14+00:00");
        assert_eq!(v["mailboxes"][0]["email"], "me@example.net");
        assert_eq!(v["support_pgp"], false);
        assert_eq!(v["pinned"], true);
        assert_eq!(v["name"], "Name");
    }

    #[test]
    fn addy_alias_shape() {
        let v = addy_alias(&sample_alias());
        assert_eq!(v["local_part"], "hello");
        assert_eq!(v["email"], "hello@example.com");
        assert_eq!(v["active"], true);
        assert_eq!(v["created_at"], "2020-04-06 17:57:14");
        assert_eq!(v["labels"][0]["name"], "shopping");
        assert_eq!(v["emails_forwarded"], 2);
    }

    #[test]
    fn deleted_alias_is_inactive_for_addy() {
        let mut a = sample_alias();
        a.deleted_at = Some(1586195834);
        let v = addy_alias(&a);
        assert_eq!(v["active"], false);
        assert_eq!(v["deleted_at"], "2020-04-06 17:57:14");
    }
}
