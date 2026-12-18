use crate::email_parse::{AttachmentData, ParsedEmail};
use crate::email_rules::{obfuscate_sender, strip_tracking_pixels};
use mail_builder::headers::address::Address;
use mail_builder::headers::content_type::ContentType;
use mail_builder::headers::text::Text as HeaderText;
use mail_builder::mime::{BodyPart, MimePart};
use mail_builder::MessageBuilder as MimeBuilder;

#[derive(Debug, Clone)]
pub struct OutboundMail {
    pub from_email: String,
    pub from_name: Option<String>,
    pub to: String,
    pub reply_to: Option<String>,
    pub subject: String,
    pub text: Option<String>,
    pub html: Option<String>,
    pub attachments: Vec<AttachmentData>,
    pub in_reply_to: Option<String>,
}

pub fn format_address(mail: &OutboundMail) -> String {
    match mail
        .from_name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        Some(name) => format!("{} <{}>", name, mail.from_email),
        None => mail.from_email.clone(),
    }
}

pub fn build_forward_mail(
    parsed: &ParsedEmail,
    alias_email: &str,
    reply_to: &str,
    destination: &str,
    sender_format: &str,
    strip_trackers: bool,
) -> OutboundMail {
    let from_name = obfuscate_sender(
        parsed.from_name.as_deref(),
        &parsed.from_email,
        sender_format,
    );
    let html = parsed.html.clone().map(|h| {
        if strip_trackers {
            strip_tracking_pixels(&h)
        } else {
            h
        }
    });
    OutboundMail {
        from_email: alias_email.to_string(),
        from_name: Some(from_name),
        to: destination.to_string(),
        reply_to: Some(reply_to.to_string()),
        subject: parsed.subject.clone(),
        text: parsed.text.clone(),
        html,
        attachments: parsed.attachments.clone(),
        in_reply_to: None,
    }
}

pub fn build_reply_mail(
    parsed: &ParsedEmail,
    alias_email: &str,
    alias_from_name: Option<&str>,
    contact_email: &str,
) -> OutboundMail {
    let subject = if parsed.subject.to_ascii_lowercase().starts_with("re:") {
        parsed.subject.clone()
    } else {
        format!("Re: {}", parsed.subject)
    };
    OutboundMail {
        from_email: alias_email.to_string(),
        from_name: alias_from_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        to: contact_email.to_string(),
        reply_to: None,
        subject,
        text: parsed.text.clone(),
        html: parsed.html.clone(),
        attachments: parsed.attachments.clone(),
        in_reply_to: parsed.message_id.clone(),
    }
}

fn with_body<'a>(mut builder: MimeBuilder<'a>, mail: &OutboundMail) -> MimeBuilder<'a> {
    if let Some(text) = &mail.text {
        builder = builder.text_body(text.clone());
    }
    if let Some(html) = &mail.html {
        builder = builder.html_body(html.clone());
    }
    for attachment in &mail.attachments {
        let content_type = ContentType::new(attachment.content_type.clone());
        let data = BodyPart::Binary(attachment.data.clone().into());
        if attachment.inline {
            if let Some(cid) = &attachment.cid {
                builder = builder.inline(content_type, cid.clone(), data);
            } else {
                builder = builder.inline(content_type, attachment.filename.clone(), data);
            }
        } else {
            builder = builder.attachment(content_type, attachment.filename.clone(), data);
        }
    }
    builder
}

fn address_from_mail(mail: &OutboundMail) -> Address<'static> {
    let from_name: Option<String> = mail
        .from_name
        .clone()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Address::new_address(from_name, mail.from_email.clone())
}

pub fn build_raw_mime(mail: &OutboundMail, now: i64, msg_id: &str) -> Result<String, String> {
    let mut builder = MimeBuilder::new()
        .from(address_from_mail(mail))
        .to(mail.to.clone())
        .subject(mail.subject.clone())
        .date(now)
        .message_id(msg_id.to_string());

    if let Some(reply_to) = &mail.reply_to {
        builder = builder.reply_to(reply_to.clone());
    }
    builder = with_body(builder, mail);
    if let Some(in_reply_to) = &mail.in_reply_to {
        builder = builder.in_reply_to(in_reply_to.clone());
    }
    builder.write_to_string().map_err(|e| e.to_string())
}

/// Builds an RFC 3156 PGP/MIME message: the MIME body is encrypted to the
/// recipient's OpenPGP key and wrapped in `multipart/encrypted`.
pub fn build_pgp_mime(
    mail: &OutboundMail,
    armored_key: &str,
    now: i64,
    msg_id: &str,
) -> Result<String, String> {
    let inner = with_body(MimeBuilder::new(), mail);
    let mut inner_bytes = Vec::new();
    inner
        .write_body(&mut inner_bytes)
        .map_err(|e| format!("inner MIME serialization failed: {}", e))?;
    let encrypted = crate::pgp::encrypt_mime(armored_key, &inner_bytes)?;

    let version_part = MimePart::new(
        ContentType::new("application/pgp-encrypted"),
        BodyPart::Text("Version: 1".into()),
    )
    .transfer_encoding("7bit")
    .header(
        "Content-Description",
        HeaderText::new("PGP/MIME version identification"),
    );
    let encrypted_part = MimePart::new(
        ContentType::new("application/octet-stream"),
        BodyPart::Text(encrypted.into()),
    )
    .transfer_encoding("7bit")
    .header(
        "Content-Description",
        HeaderText::new("OpenPGP encrypted message"),
    )
    .header(
        "Content-Disposition",
        ContentType::new("inline").attribute("filename", "encrypted.asc"),
    );
    let outer_ct =
        ContentType::new("multipart/encrypted").attribute("protocol", "application/pgp-encrypted");
    let outer_body = MimePart::new(
        outer_ct,
        BodyPart::Multipart(vec![version_part, encrypted_part]),
    );

    let mut builder = MimeBuilder::new()
        .from(address_from_mail(mail))
        .to(mail.to.clone())
        .subject(mail.subject.clone())
        .date(now)
        .message_id(msg_id.to_string())
        .body(outer_body);
    if let Some(reply_to) = &mail.reply_to {
        builder = builder.reply_to(reply_to.clone());
    }
    builder.write_to_string().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email_parse::{parse_email, tests::SAMPLE_EML};

    #[test]
    fn rewrite_forward_headers_body_and_attachments() {
        let parsed = parse_email(SAMPLE_EML).unwrap();
        let out = build_forward_mail(
            &parsed,
            "shop@example.test",
            "reply+tok@example.test",
            "admin@example.com",
            "AT",
            true,
        );
        let raw = build_raw_mime(&out, 1797544715, "test-msg@example.test").unwrap();
        let reparsed = parse_email(raw.as_bytes()).unwrap();
        assert_eq!(reparsed.from_email, "shop@example.test");
        assert!(reparsed
            .from_name
            .as_deref()
            .unwrap_or("")
            .contains("support at shop.com"));
        assert_eq!(reparsed.subject, "Hello from shop");
        assert_eq!(
            reparsed.text.as_deref().unwrap_or("").trim(),
            "Hi there, this is a test."
        );
        let html = reparsed.html.as_deref().unwrap_or("");
        assert!(html.contains("logo.png"));
        assert!(!html.contains("track.test"));
        assert_eq!(reparsed.attachments.len(), 1);
        assert_eq!(reparsed.attachments[0].filename, "invoice.pdf");
        assert_eq!(reparsed.attachments[0].data, b"%PDF-1.4\n");
        assert!(raw.contains("reply+tok@example.test"), "raw:\n{}", raw);
        assert!(
            raw.to_ascii_lowercase().contains("reply-to"),
            "raw:\n{}",
            raw
        );
        assert!(raw.contains("admin@example.com"), "raw:\n{}", raw);
    }

    #[test]
    fn pgp_mime_wraps_encrypted_body() {
        let parsed = parse_email(SAMPLE_EML).unwrap();
        let out = build_forward_mail(
            &parsed,
            "shop@example.test",
            "reply+tok@example.test",
            "admin@example.com",
            "AT",
            true,
        );
        let pub_key = include_str!("../tests/fixtures/alice@autocrypt.example.pub.asc");
        let raw = build_pgp_mime(&out, pub_key, 1797544715, "pgp-test@example.test").unwrap();
        assert!(raw.contains("multipart/encrypted"));
        assert!(raw.contains("protocol=\"application/pgp-encrypted\""));
        assert!(raw.contains("application/pgp-encrypted"));
        assert!(raw.contains("-----BEGIN PGP MESSAGE-----"));
        assert!(raw.contains("From:"));
        assert!(raw.contains("Subject: Hello from shop"));
        let reparsed = parse_email(raw.as_bytes()).unwrap();
        assert_eq!(reparsed.subject, "Hello from shop");
        assert_eq!(reparsed.from_email, "shop@example.test");
    }

    #[test]
    fn rewrite_reply_threads_and_prefixes_subject() {
        let parsed = parse_email(SAMPLE_EML).unwrap();
        let out = build_reply_mail(
            &parsed,
            "shop@example.test",
            Some("Shop"),
            "support@shop.com",
        );
        assert_eq!(out.subject, "Re: Hello from shop");
        assert_eq!(out.to, "support@shop.com");
        assert_eq!(out.in_reply_to.as_deref(), Some("inbound-test-1@shop.com"));
        let raw = build_raw_mime(&out, 1797544715, "reply-test@example.test").unwrap();
        let reparsed = parse_email(raw.as_bytes()).unwrap();
        assert_eq!(reparsed.from_email, "shop@example.test");
        assert_eq!(reparsed.from_name.as_deref(), Some("Shop"));
        assert_eq!(reparsed.subject, "Re: Hello from shop");
        assert_eq!(
            reparsed.in_reply_to.as_deref(),
            Some("inbound-test-1@shop.com")
        );
        assert!(raw.contains("To: <support@shop.com>") || raw.contains("To: support@shop.com"));
    }
}
