#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddySendParts {
    pub alias_local: String,
    pub target_email: String,
}

/// Parses a full local part of an addy.io "send from alias" address:
/// `localpart+recipient-local=recipient-domain` -> alias local `localpart`, target `recipient-local@recipient-domain`.
pub fn parse_addy_send_local(local_full: &str) -> Option<AddySendParts> {
    let (alias_local, ext) = local_full.split_once('+')?;
    let (dest_local, dest_domain) = ext.rsplit_once('=')?;
    if alias_local.is_empty() || dest_local.is_empty() || dest_domain.is_empty() {
        return None;
    }
    if !dest_domain.contains('.') {
        return None;
    }
    Some(AddySendParts {
        alias_local: alias_local.to_ascii_lowercase(),
        target_email: format!("{}@{}", dest_local, dest_domain).to_ascii_lowercase(),
    })
}

/// Parses SimpleLogin reply address local part: `reply+<token>` -> token.
pub fn parse_simplelogin_reply_local(local: &str) -> Option<String> {
    let token = local.strip_prefix("reply+")?;
    if token.is_empty() || token.contains('+') {
        return None;
    }
    Some(token.to_string())
}

/// Splits an alias local part with a plus-address tag: `foo+tag` -> `("foo", "tag")`.
pub fn split_plus_tag(local: &str) -> Option<(&str, &str)> {
    let (base, tag) = local.split_once('+')?;
    if base.is_empty() || tag.is_empty() {
        return None;
    }
    Some((base, tag))
}

pub fn reply_address(token: &str, alias_domain: &str) -> String {
    format!("reply+{}@{}", token, alias_domain)
}

/// Parses `"First Last <a@b>"` or `"a@b"`. Returns (display name, lowercase email).
pub fn parse_contact(raw: &str) -> Option<(Option<String>, String)> {
    let trimmed = raw.trim();
    if let Some(open) = trimmed.rfind('<') {
        if let Some(close) = trimmed[open + 1..].find('>') {
            let email = trimmed[open + 1..open + 1 + close]
                .trim()
                .to_ascii_lowercase();
            if !is_valid_email(&email) {
                return None;
            }
            let name_raw = trimmed[..open].trim().trim_matches('"').trim();
            let name = if name_raw.is_empty() {
                None
            } else {
                Some(name_raw.to_string())
            };
            return Some((name, email));
        }
    }
    let email = trimmed.to_ascii_lowercase();
    if is_valid_email(&email) {
        Some((None, email))
    } else {
        None
    }
}

pub fn parse_email_header(raw: &str) -> Option<(Option<String>, String)> {
    parse_contact(raw)
}

pub fn is_valid_email(email: &str) -> bool {
    let email = email.trim();
    if email.is_empty() || email.len() > 254 || email.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = email.rsplit_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && local
            .bytes()
            .all(|b| !b.is_ascii_control() && b != b'<' && b != b'>')
}

pub fn normalize_domain(domain: &str) -> String {
    domain
        .trim()
        .trim_start_matches('@')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Formats a sender display name for the rewritten From header, following SimpleLogin's sender_format setting.
pub fn obfuscate_sender(name: Option<&str>, email: &str, format: &str) -> String {
    let (local, domain) = email.split_once('@').unwrap_or((email, ""));
    let at_form = if domain.is_empty() {
        email.to_string()
    } else {
        format!("{} at {}", local, domain)
    };
    let display = name.map(str::trim).filter(|n| !n.is_empty());
    match format.to_ascii_uppercase().as_str() {
        "A" => email.to_string(),
        "AT_ONLY" | "NO_NAME" => at_form,
        "NAME_ONLY" => display.unwrap_or(&at_form).to_string(),
        _ => match display {
            Some(n) => format!("{} ({})", n, at_form),
            None => at_form,
        },
    }
}

pub fn domain_of_email(email: &str) -> Option<&str> {
    email.rsplit_once('@').map(|(_, d)| d)
}

pub fn matches_block_rule(sender: &str, rule_type: &str, value: &str) -> bool {
    match rule_type {
        "email" => sender.eq_ignore_ascii_case(value),
        "domain" => domain_of_email(sender)
            .map(|d| d.eq_ignore_ascii_case(value))
            .unwrap_or(false),
        _ => false,
    }
}

/// Short prefix suggestion from a hostname like "www.example.com" -> "example".
pub fn prefix_suggestion_from_hostname(hostname: &str) -> String {
    let host = hostname.trim().to_ascii_lowercase();
    if host.is_empty() {
        return String::new();
    }
    let host = host.trim_start_matches("www.");
    let first = host.split('.').next().unwrap_or("");
    let cleaned: String = first
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect::<String>()
        .to_ascii_lowercase();
    if cleaned.len() > 30 {
        cleaned[..30].to_string()
    } else {
        cleaned
    }
}

/// Conservatively removes `<img>` tags that look like tracking pixels
/// (1x1 dimensions or hidden via inline style). Leaves everything else untouched.
pub fn strip_tracking_pixels(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<img") {
        let start = pos + rel;
        out.push_str(&html[pos..start]);
        let Some(end_rel) = lower[start..].find('>') else {
            out.push_str(&html[start..]);
            return out;
        };
        let end = start + end_rel + 1;
        let tag_low = &lower[start..end];
        let is_pixel = tag_low.contains("width=\"1\"")
            || tag_low.contains("width='1'")
            || tag_low.contains("width=1")
            || tag_low.contains("height=\"1\"")
            || tag_low.contains("height='1'")
            || tag_low.contains("height=1")
            || tag_low.contains("display:none")
            || tag_low.contains("display: none")
            || tag_low.contains("visibility:hidden")
            || tag_low.contains("visibility: hidden");
        if !is_pixel {
            out.push_str(&html[start..end]);
        }
        pos = end;
    }
    out.push_str(&html[pos..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_addy_send_address() {
        let p = parse_addy_send_local("first+hello=example.com").unwrap();
        assert_eq!(p.alias_local, "first");
        assert_eq!(p.target_email, "hello@example.com");
        assert!(parse_addy_send_local("first").is_none());
        assert!(parse_addy_send_local("first+hello").is_none());
        assert!(parse_addy_send_local("reply+tok").is_none());
    }

    #[test]
    fn splits_plus_tags() {
        assert_eq!(split_plus_tag("foo+bar"), Some(("foo", "bar")));
        assert_eq!(split_plus_tag("foo+a+b"), Some(("foo", "a+b")));
        assert_eq!(split_plus_tag("foo"), None);
        assert_eq!(split_plus_tag("+bar"), None);
        assert_eq!(split_plus_tag("foo+"), None);
    }

    #[test]
    fn parses_simplelogin_reply_address() {
        assert_eq!(
            parse_simplelogin_reply_local("reply+abc123").as_deref(),
            Some("abc123")
        );
        assert_eq!(parse_simplelogin_reply_local("reply+a+b"), None);
        assert_eq!(parse_simplelogin_reply_local("other+abc"), None);
    }

    #[test]
    fn parses_contacts_and_emails() {
        let (n, e) = parse_contact("First Last <First@Example.com>").unwrap();
        assert_eq!(n.as_deref(), Some("First Last"));
        assert_eq!(e, "first@example.com");
        let (n, e) = parse_contact("a@b.co").unwrap();
        assert_eq!(n, None);
        assert_eq!(e, "a@b.co");
        assert!(parse_contact("not an email").is_none());
        assert!(!is_valid_email("a@b"));
        assert!(is_valid_email("a@b.co"));
    }

    #[test]
    fn obfuscates_senders() {
        assert_eq!(
            obfuscate_sender(Some("Shop"), "news@shop.com", "AT"),
            "Shop (news at shop.com)"
        );
        assert_eq!(
            obfuscate_sender(None, "news@shop.com", "AT"),
            "news at shop.com"
        );
        assert_eq!(
            obfuscate_sender(Some("Shop"), "news@shop.com", "NAME_ONLY"),
            "Shop"
        );
    }

    #[test]
    fn hostname_suggestions() {
        assert_eq!(
            prefix_suggestion_from_hostname("www.example.com"),
            "example"
        );
        assert_eq!(prefix_suggestion_from_hostname(""), "");
    }

    #[test]
    fn strips_tracking_pixels_only() {
        let html = r#"<p>Hi</p><img src="https://t.example/x.gif" width="1" height="1"><img src="https://cdn.example/logo.png" width="200">"#;
        let got = strip_tracking_pixels(html);
        assert!(!got.contains("x.gif"));
        assert!(got.contains("logo.png"));
        assert!(got.contains("<p>Hi</p>"));
    }
}
