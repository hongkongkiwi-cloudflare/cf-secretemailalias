use mail_parser::{MessageParser, MimeHeaders};

#[derive(Debug, Clone, Default)]
pub struct AttachmentData {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    pub inline: bool,
    pub cid: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedEmail {
    pub from_email: String,
    pub from_name: Option<String>,
    pub subject: String,
    pub text: Option<String>,
    pub html: Option<String>,
    pub attachments: Vec<AttachmentData>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub dmarc_ok: bool,
}

/// Trust only the first `Authentication-Results` field when Cloudflare is the
/// receiving MX: its authserv-id must be `mx.cloudflare.net` and it must report
/// an explicit `dmarc=pass`.
fn dmarc_passed(value: &str) -> bool {
    let mut parts = value.split(';');
    let Some(authserv) = parts.next() else {
        return false;
    };
    let authserv_id = authserv
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if authserv_id != "mx.cloudflare.net" {
        return false;
    }
    parts.any(|part| {
        part.split_whitespace()
            .any(|token| token.eq_ignore_ascii_case("dmarc=pass"))
    })
}

pub fn parse_email(raw: &[u8]) -> Option<ParsedEmail> {
    let parser = MessageParser::default();
    let msg = parser.parse(raw)?;

    let from_addr = msg.from().and_then(|a| a.first());
    let from_email = from_addr
        .and_then(|a| a.address())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let from_name = from_addr
        .and_then(|a| a.name())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let subject = msg.subject().unwrap_or("").to_string();
    let text = if msg.text_body_count() > 0 {
        msg.body_text(0).map(|c| c.into_owned())
    } else {
        None
    };
    let html = if msg.html_body_count() > 0 {
        msg.body_html(0).map(|c| c.into_owned())
    } else {
        None
    };

    let mut attachments = Vec::new();
    for part in msg.attachments() {
        let filename = part
            .attachment_name()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "attachment".to_string());
        let content_type = part
            .content_type()
            .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("octet-stream")))
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let data = part.contents().to_vec();
        let cid = part
            .content_id()
            .map(|c| {
                c.trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_string()
            })
            .filter(|s| !s.is_empty());
        let inline = cid.is_some()
            || part
                .content_disposition()
                .map(|d| d.is_inline())
                .unwrap_or(false);
        attachments.push(AttachmentData {
            filename,
            content_type,
            data,
            inline,
            cid,
        });
    }

    let mut message_id = msg
        .message_id()
        .map(|s| s.trim().trim_matches(|c| c == '<' || c == '>').to_string())
        .filter(|s| !s.is_empty());
    let mut in_reply_to = None;
    let mut auth_results_first: Option<String> = None;
    for (name, value) in msg.headers_raw() {
        match name.to_ascii_lowercase().as_str() {
            "authentication-results" if auth_results_first.is_none() => {
                auth_results_first = Some(value.to_string());
            }
            "in-reply-to" if in_reply_to.is_none() => {
                in_reply_to = Some(
                    value
                        .trim()
                        .trim_matches(|c| c == '<' || c == '>')
                        .to_string(),
                );
            }
            "message-id" if message_id.is_none() => {
                message_id = Some(
                    value
                        .trim()
                        .trim_matches(|c| c == '<' || c == '>')
                        .to_string(),
                );
            }
            _ => {}
        }
    }

    let dmarc_ok = auth_results_first
        .as_deref()
        .map(dmarc_passed)
        .unwrap_or(false);

    Some(ParsedEmail {
        from_email,
        from_name,
        subject,
        text,
        html,
        attachments,
        message_id,
        in_reply_to,
        dmarc_ok,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const SAMPLE_EML: &[u8] = b"From: \"Shop Support\" <support@shop.com>\r\n\
To: shop@example.test\r\n\
Subject: Hello from shop\r\n\
Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass\r\n\
Message-ID: <inbound-test-1@shop.com>\r\n\
Date: Tue, 17 Dec 2026 20:00:00 +0000\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"outer\"\r\n\
\r\n\
--outer\r\n\
Content-Type: multipart/alternative; boundary=\"alt\"\r\n\
\r\n\
--alt\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Hi there, this is a test.\r\n\
--alt\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<html><body><p>Hi there, this is a test.</p><img src=\"https://track.test/p.gif\" width=\"1\" height=\"1\"><img src=\"https://cdn.test/logo.png\" width=\"120\"></body></html>\r\n\
--alt--\r\n\
--outer\r\n\
Content-Type: application/pdf; name=\"invoice.pdf\"\r\n\
Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0xLjQK\r\n\
--outer--\r\n";

    #[test]
    fn dmarc_requires_first_cloudflare_authserv_and_pass() {
        assert!(dmarc_passed(
            "mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass"
        ));
        assert!(dmarc_passed(
            "mx.cloudflare.net 1; dmarc=pass header.from=example.com"
        ));
        assert!(!dmarc_passed("evil.example; mx.cloudflare.net; dmarc=pass"));
        assert!(!dmarc_passed(
            "mx.cloudflare.net; spf=pass; dkim=pass; dmarc=fail"
        ));
        assert!(!dmarc_passed("mx.cloudflare.net; spf=pass"));
        assert!(!dmarc_passed(""));
    }

    #[test]
    fn ignores_spoofed_later_authentication_results() {
        let raw = b"From: a@b.co\r\nTo: x@y.co\r\nSubject: s\r\nAuthentication-Results: evil.example; mx.cloudflare.net; dmarc=pass\r\nAuthentication-Results: mx.cloudflare.net; dmarc=pass\r\n\r\nbody";
        let p = parse_email(raw).unwrap();
        assert!(!p.dmarc_ok);
    }

    #[test]
    fn parses_forwarded_mail_shape() {
        let p = parse_email(SAMPLE_EML).unwrap();
        assert_eq!(p.from_email, "support@shop.com");
        assert_eq!(p.from_name.as_deref(), Some("Shop Support"));
        assert_eq!(p.subject, "Hello from shop");
        assert_eq!(p.message_id.as_deref(), Some("inbound-test-1@shop.com"));
        assert!(p.dmarc_ok);
        assert!(p.text.as_deref().unwrap_or("").contains("this is a test"));
        assert!(p.html.as_deref().unwrap_or("").contains("logo.png"));
        assert_eq!(p.attachments.len(), 1);
        assert_eq!(p.attachments[0].filename, "invoice.pdf");
        assert_eq!(p.attachments[0].content_type, "application/pdf");
        assert_eq!(p.attachments[0].data, b"%PDF-1.4\n");
    }
}
