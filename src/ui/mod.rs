use alias_core::email_parse::ParsedEmail;
use alias_core::email_rules::reply_address;
use alias_core::models::{
    Activity, Alias, ApiKey, ArchivedMessage, BlockRule, Contact, Domain, Label, Passkey,
    Recipient, User, UserSettings,
};
use alias_core::util::format_datetime;
use maud::{html, Html, DOCTYPE};

pub struct LayoutCtx<'a> {
    pub title: &'a str,
    pub user: Option<&'a User>,
    pub active: &'a str,
    pub outbound: &'a str,
    pub flash: Option<(&'a str, bool)>,
    pub csrf: &'a str,
}

fn nav_link(href: &str, label: &str, key: &str, active: &str) -> Html {
    html! {
        a href=(href) class=(if active == key { "active" } else { "" }) { (label) }
    }
}

pub fn layout(ctx: &LayoutCtx<'_>, content: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (ctx.title) " · cf-secretemailalias" }
                meta name="csrf-token" content=(ctx.csrf);
                link rel="stylesheet" href="/assets/app.css";
                script src="/assets/webauthn.js" defer="" {}
            }
            body {
                header class="topbar" {
                    a class="brand" href="/" { "cf-secretemailalias" }
                    @if let Some(u) = ctx.user {
                        nav class="nav" {
                            (nav_link("/", "Dashboard", "dashboard", ctx.active))
                            (nav_link("/aliases", "Aliases", "aliases", ctx.active))
                            (nav_link("/recipients", "Recipients", "recipients", ctx.active))
                            (nav_link("/domains", "Domains", "domains", ctx.active))
                            (nav_link("/api-keys", "API Keys", "api-keys", ctx.active))
                            (nav_link("/labels", "Labels", "labels", ctx.active))
                            (nav_link("/blocklist", "Blocklist", "blocklist", ctx.active))
                            (nav_link("/inbox", "Inbox", "inbox", ctx.active))
                            (nav_link("/messages", "Activity", "messages", ctx.active))
                            (nav_link("/settings", "Settings", "settings", ctx.active))
                            @if u.is_admin {
                                (nav_link("/users", "Users", "users", ctx.active))
                            }
                            (nav_link("/account", "Account", "account", ctx.active))
                            form method="post" action="/logout" class="inline" {
                                input type="hidden" name="_csrf" value=(ctx.csrf);
                                button type="submit" class="linklike" { "Logout" }
                            }
                        }
                        span class="pill" { "outbound: " (ctx.outbound) }
                    } @else {
                        nav class="nav" {
                            a href="/login" { "Login" }
                            a href="/auth/register" { "Register" }
                        }
                    }
                }
                @if let Some((msg, ok)) = ctx.flash {
                    div class=(if ok { "flash ok" } else { "flash err" }) { (msg) }
                }
                main class="container" {
                    (content)
                }
            }
        }
    }
}

fn field_value(opt: Option<&str>) -> &str {
    opt.unwrap_or("")
}

fn query_encode(value: &str) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("x", value);
    ser.finish().trim_start_matches("x=").to_string()
}

fn login_content() -> Html {
    html! {
        div class="card narrow" {
            h1 { "Sign in" }
            p class="muted" { "Sign in to manage aliases, domains, recipients, and API keys for your browser extensions." }
            form method="post" action="/login" {
                label { "Email or username" }
                input type="text" name="login" autocomplete="username" autofocus="autofocus";
                label { "Password" }
                input type="password" name="password" autocomplete="current-password";
                label { "Authenticator code (if 2FA is enabled)" }
                input type="text" name="otp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="123456";
                button type="submit" class="primary" { "Sign in" }
            }
            hr;
            div class="row" {
                button type="button" id="passkey-login" class="primary" { "Sign in with a passkey" }
                a href="/forgot" { "Forgot password?" }
            }
            div id="passkey-error" class="flash err" hidden="" {}
            p class="muted" { "Passkeys work over HTTPS (or localhost) in modern browsers. Browser extensions continue to use API keys." }
        }
    }
}

pub fn login_page(error: Option<&str>) -> Html {
    let ctx = LayoutCtx {
        title: "Login",
        user: None,
        active: "",
        outbound: "",
        flash: error.map(|e| (e, false)),
        csrf: "",
    };
    layout(&ctx, login_content())
}

pub fn login_page_with_flash(flash: Option<(&str, bool)>) -> Html {
    let ctx = LayoutCtx {
        title: "Login",
        user: None,
        active: "",
        outbound: "",
        flash,
        csrf: "",
    };
    layout(&ctx, login_content())
}

pub fn register_page(error: Option<&str>) -> Html {
    let ctx = LayoutCtx {
        title: "Register",
        user: None,
        active: "",
        outbound: "",
        flash: error.map(|e| (e, false)),
        csrf: "",
    };
    let content = html! {
        div class="card narrow" {
            h1 { "Create account" }
            p class="muted" { "Register to create email aliases and API keys for browser extensions and password managers." }
            form method="post" action="/register" {
                label { "Email" }
                input type="email" name="email" autocomplete="email" required="required";
                label { "Name (optional)" }
                input type="text" name="name" autocomplete="name";
                label { "Password (min 8 characters)" }
                input type="password" name="password" autocomplete="new-password" minlength="8" required="required";
                button type="submit" class="primary" { "Create account" }
            }
            p class="muted" { "Already have an account? " a href="/login" { "Sign in" } }
        }
    };
    layout(&ctx, content)
}

pub fn setup_page(any_users: bool, bootstrap_required: bool, error: Option<&str>) -> Html {
    let ctx = LayoutCtx {
        title: "Setup",
        user: None,
        active: "",
        outbound: "",
        flash: error.map(|e| (e, false)),
        csrf: "",
    };
    let content = html! {
        div class="card narrow" {
            h1 { @if any_users { "Add administrator" } @else { "Initial setup" } }
            p class="muted" {
                @if any_users {
                    "Users already exist. To add another administrator, provide the bootstrap token configured on this deployment."
                } @else {
                    "Create the first administrator account. You can add domains and recipients afterwards."
                }
            }
            form method="post" action="/setup" {
                label { "Email" }
                input type="email" name="email" required="required";
                label { "Username (optional)" }
                input type="text" name="username";
                label { "Display name (optional)" }
                input type="text" name="name";
                label { "Password" }
                input type="password" name="password" required="required";
                @if bootstrap_required || any_users {
                    label { "Bootstrap token" }
                    input type="password" name="bootstrap_token";
                }
                button type="submit" class="primary" { "Create administrator" }
            }
        }
    };
    layout(&ctx, content)
}

pub struct DashboardView<'a> {
    pub stats: &'a crate::db::aliases::UserStats,
    pub aliases: i64,
    pub recipients: i64,
    pub domains: &'a [Domain],
    pub provider: &'a str,
    pub outbound_capable: bool,
    pub has_send_email: bool,
    pub alias_domain: Option<&'a str>,
}

pub fn dashboard_page(ctx: &LayoutCtx<'_>, v: &DashboardView<'_>) -> Html {
    let content = html! {
        @if let Some(u) = ctx.user {
            @if !u.email_verified {
                div class="flash err" {
                    "Your email address is not verified yet. "
                    form method="post" action="/account/verify/resend" class="inline" {
                        input type="hidden" name="_csrf" value=(ctx.csrf);
                        button type="submit" class="small" { "Resend verification email" }
                    }
                }
            }
        }
        h1 { "Dashboard" }
        div class="grid stats" {
            div class="stat" { span class="muted" { "Aliases" } strong { (v.aliases) } }
            div class="stat" { span class="muted" { "Forwarded" } strong { (v.stats.nb_forward) } }
            div class="stat" { span class="muted" { "Replied" } strong { (v.stats.nb_reply) } }
            div class="stat" { span class="muted" { "Blocked" } strong { (v.stats.nb_block) } }
            div class="stat" { span class="muted" { "Recipients" } strong { (v.recipients) } }
        }
        div class="grid two" {
            section class="card" {
                h2 { "Outbound mail" }
                p {
                    "Provider: " strong { (v.provider) }
                    " · Rewrites/replies: " strong { @if v.outbound_capable { "enabled" } @else { "forward-only" } }
                }
                p class="muted" {
                    @if v.has_send_email {
                        "Cloudflare send_email binding detected. On the Free plan sends are limited to verified destination addresses; arbitrary replies need Workers Paid."
                    } @else {
                        "No Cloudflare send_email binding detected. Configure RESEND_API_KEY / BREVO_API_KEY or add the binding to enable rewrites and replies."
                    }
                }
                p class="muted" { "For forward-only mode, incoming mail is forwarded unmodified via Email Routing to verified destinations." }
            }
            section class="card" {
                h2 { "Setup checklist" }
                ol class="checklist" {
                    li { "Enable Cloudflare Email Routing for your alias domain and add MX/SPF records." }
                    li { "Set Email Routing catch-all rule to " strong { "Send to a Worker" } " → this Worker." }
                    li { "Verify your destination inbox(es) under Email Routing → Destination addresses." }
                    li { "Add the domain and recipient below, then create an API key." }
                    li { "In the browser extension, set the API URL / Change Instance to this Worker origin." }
                }
                @if let Some(d) = v.alias_domain {
                    p class="muted" { "Configured shared domain: " code { (d) } }
                }
            }
        }
        section class="card" {
            h2 { "Domains" }
            @if v.domains.is_empty() {
                p class="muted" { "No domains configured yet. " a href="/domains" { "Add a domain" } " to start creating aliases." }
            } @else {
                ul class="chips" {
                    @for d in v.domains {
                        li class="chip" { (d.name) }
                    }
                }
            }
            p { a class="button" href="/domains" { "Manage domains" } " " a class="button" href="/recipients" { "Manage recipients" } " " a class="button" href="/api-keys" { "Create API key" } }
        }
    };
    layout(ctx, content)
}

pub fn aliases_page(
    ctx: &LayoutCtx<'_>,
    aliases: &[Alias],
    domains: &[Domain],
    recipients: &[Recipient],
    query: &str,
    page: i64,
    total: i64,
) -> Html {
    let content = html! {
        h1 { "Aliases" }
        div class="grid two" {
            section class="card" {
                h2 { "Create alias" }
                @if domains.is_empty() {
                    p class="muted" { "Add a domain first in " a href="/domains" { "Domains" } "." }
                } @else {
                    form method="post" action="/aliases/create" {
                        input type="hidden" name="_csrf" value=(ctx.csrf);
                        label { "Generator" }
                        select name="mode" {
                            option value="uuid" { "UUID" }
                            option value="word" { "Word" }
                            option value="random_characters" { "Random characters" }
                            option value="random_words" { "Random words" }
                            option value="custom" { "Custom prefix" }
                        }
                        label { "Local part (for custom)" }
                        input type="text" name="prefix" placeholder="e.g. hello";
                        label { "Domain" }
                        select name="domain" {
                            @for d in domains {
                                option value=(d.name) { (d.name) }
                            }
                        }
                        label { "Note" }
                        input type="text" name="note";
                        label { "From name (optional)" }
                        input type="text" name="from_name";
                        button type="submit" class="primary" { "Create alias" }
                    }
                    p class="muted" { "Sender format is configured in " a href="/settings" { "Settings" } "." }
                }
            }
            section class="card" {
                h2 { "Search" }
                form method="get" action="/aliases" class="row" {
                    input type="text" name="q" value=(query) placeholder="Search aliases";
                    button type="submit" { "Search" }
                }
                p class="muted" { (total) " alias(es) · page " (page + 1) }
                p class="muted" { "Recipients available: " (recipients.len()) }
            }
        }
        @if aliases.is_empty() {
            div class="card" { p class="muted" { "No aliases yet." } }
        } @else {
            table class="table" {
                thead {
                    tr { th { "Alias" } th { "Note" } th { "Recipients" } th { "Forwarded" } th { "Replied" } th { "Blocked" } th { "Status" } th { "" } }
                }
                tbody {
                    @for a in aliases {
                        tr {
                            td { a href=(format!("/aliases/{}", a.id)) { (a.email) } }
                            td { (field_value(a.note.as_deref())) }
                            td {
                                @for (i, r) in a.recipients.iter().enumerate() {
                                    @if i > 0 { ", " }
                                    (r.email)
                                }
                            }
                            td { (a.nb_forward) }
                            td { (a.nb_reply) }
                            td { (a.nb_block) }
                            td {
                                @if a.deleted_at.is_some() { span class="badge muted" { "deleted" } }
                                @else if a.enabled { span class="badge ok" { "enabled" } }
                                @else { span class="badge err" { "disabled" } }
                                @if a.pinned { " " span class="badge" { "pinned" } }
                            }
                            td class="actions" {
                                form method="post" action=(format!("/aliases/{}/toggle", a.id)) class="inline" {
                                    input type="hidden" name="_csrf" value=(ctx.csrf);
                                    button type="submit" class="small" { @if a.enabled { "Disable" } @else { "Enable" } }
                                }
                                form method="post" action=(format!("/aliases/{}/delete", a.id)) class="inline" {
                                    input type="hidden" name="_csrf" value=(ctx.csrf);
                                    button type="submit" class="small danger" { "Delete" }
                                }
                            }
                        }
                    }
                }
            }
            @if page > 0 || aliases.len() as i64 >= 20 {
                div class="pager" {
                    @if page > 0 {
                        a class="button" href=(format!("/aliases?page={}&q={}", page - 1, query_encode(query))) { "Previous" }
                    }
                    @if ((page + 1) * 20) < total {
                        a class="button" href=(format!("/aliases?page={}&q={}", page + 1, query_encode(query))) { "Next" }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn alias_detail_page(
    ctx: &LayoutCtx<'_>,
    alias: &Alias,
    recipients: &[Recipient],
    all_labels: &[Label],
    contacts: &[Contact],
    activities: &[Activity],
) -> Html {
    let content = html! {
        p class="crumbs" { a href="/aliases" { "← Aliases" } }
        h1 { (alias.email) }
        div class="grid two" {
            section class="card" {
                h2 { "Edit alias" }
                form method="post" action=(format!("/aliases/{}/update", alias.id)) {
                    input type="hidden" name="_csrf" value=(ctx.csrf);
                    label { "Note" }
                    input type="text" name="note" value=(field_value(alias.note.as_deref()));
                    label { "Description" }
                    input type="text" name="description" value=(field_value(alias.description.as_deref()));
                    label { "From name" }
                    input type="text" name="from_name" value=(field_value(alias.from_name.as_deref()));
                    label { "Recipients" }
                    div class="checklist-box" {
                        @for r in recipients {
                            label class="check" {
                                input type="checkbox" name="recipient_ids" value=(r.id) checked[alias.recipients.iter().any(|ar| ar.id == r.id)];
                                span { (r.email) }
                            }
                        }
                    }
                    @if !all_labels.is_empty() {
                        label { "Labels" }
                        div class="checklist-box" {
                            @for l in all_labels {
                                label class="check" {
                                    input type="checkbox" name="label_ids" value=(l.id) checked[alias.labels.iter().any(|al| al.id == l.id)];
                                    span { (l.name) }
                                }
                            }
                        }
                    }
                    div class="row checks" {
                        label class="check" { input type="checkbox" name="enabled" checked[alias.enabled]; span { "Enabled" } }
                        label class="check" { input type="checkbox" name="pinned" checked[alias.pinned]; span { "Pinned" } }
                        label class="check" { input type="checkbox" name="disable_pgp" checked[alias.disable_pgp.unwrap_or(false)]; span { "Disable PGP encryption for this alias" } }
                    }
                    button type="submit" class="primary" { "Save" }
                }
                p class="muted" {
                    "Created " (format_datetime(alias.created_at, true))
                    " · Forwarded " (alias.nb_forward)
                    " · Replied " (alias.nb_reply)
                    " · Blocked " (alias.nb_block)
                }
                @if alias.deleted_at.is_some() {
                    form method="post" action=(format!("/aliases/{}/restore", alias.id)) class="inline" {
                        input type="hidden" name="_csrf" value=(ctx.csrf);
                        button type="submit" { "Restore alias" }
                    }
                }
            }
            section class="card" {
                h2 { "Reverse aliases / contacts" }
                form method="post" action=(format!("/aliases/{}/contacts/create", alias.id)) class="row" {
                    input type="hidden" name="_csrf" value=(ctx.csrf);
                    input type="text" name="contact" placeholder="name@example.com or Name <email>";
                    button type="submit" class="primary" { "Add contact" }
                }
                @if contacts.is_empty() {
                    p class="muted" { "Contacts are created automatically when mail is forwarded or when you add a reverse alias in the extension." }
                } @else {
                    table class="table compact" {
                        thead { tr { th { "Contact" } th { "Reverse alias" } th { "Last sent" } th { "PGP" } th { "Blocked" } th { "" } } }
                        tbody {
                            @for c in contacts {
                                tr {
                                    td { (c.email) }
                                    td { code { (reply_address(&c.reverse_alias_token, &alias.domain)) } }
                                    td { (c.last_email_sent_at.map(|t| format_datetime(t, false)).unwrap_or_else(|| "—".into())) }
                                    td {
                                        @if let Some(fp) = &c.pgp_fingerprint {
                                            code { (fp.chars().take(8).collect::<String>()) }
                                            " "
                                        }
                                        a href=(format!("/contacts/{}/pgp", c.id)) { @if c.pgp_public_key.is_some() { "Manage" } @else { "Add key" } }
                                    }
                                    td { @if c.block_forward { "yes" } @else { "no" } }
                                    td class="actions" {
                                        form method="post" action=(format!("/contacts/{}/toggle", c.id)) class="inline" {
                                            input type="hidden" name="_csrf" value=(ctx.csrf);
                                            button type="submit" class="small" { @if c.block_forward { "Unblock" } @else { "Block" } }
                                        }
                                        form method="post" action=(format!("/contacts/{}/delete", c.id)) class="inline" {
                                            input type="hidden" name="_csrf" value=(ctx.csrf);
                                            button type="submit" class="small danger" { "Delete" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                hr;
                h2 { "Send an email from this alias" }
                form method="post" action=(format!("/aliases/{}/send", alias.id)) {
                    input type="hidden" name="_csrf" value=(ctx.csrf);
                    label { "To" } input type="email" name="to" required="required";
                    label { "Subject" } input type="text" name="subject" required="required";
                    label { "Message" } textarea name="message" rows="4" required="required" {}
                    button type="submit" class="primary" { "Send from alias" }
                }
            }
        }
        section class="card" {
            h2 { "Recent activity" }
            @if activities.is_empty() {
                p class="muted" { "No activity yet." }
            } @else {
                table class="table compact" {
                    thead { tr { th { "When" } th { "Action" } th { "From" } th { "To" } } }
                    tbody {
                        @for act in activities {
                            tr {
                                td { (format_datetime(act.timestamp, false)) }
                                td { (act.action) }
                                td { (act.sender.as_deref().unwrap_or("—")) }
                                td { (act.recipient.as_deref().unwrap_or("—")) }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn recipients_page(
    ctx: &LayoutCtx<'_>,
    recipients: &[Recipient],
    counts: &[(String, i64)],
) -> Html {
    let content = html! {
        h1 { "Recipients / Mailboxes" }
        div class="card" {
            p class="muted" {
                "These are the inbox addresses aliases forward to. Each destination must also be verified in Cloudflare Email Routing → Destination addresses for forwarding/replies to work."
            }
            form method="post" action="/recipients/create" class="row" {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                input type="email" name="email" placeholder="you@example.com";
                label class="check" { input type="checkbox" name="make_default"; span { "Default" } }
                button type="submit" class="primary" { "Add recipient" }
            }
        }
        @if recipients.is_empty() {
            div class="card" { p class="muted" { "No recipients yet." } }
        } @else {
            table class="table" {
                thead { tr { th { "Email" } th { "Aliases" } th { "Default" } th { "Verified" } th { "PGP" } th { "Status" } th { "" } } }
                tbody {
                    @for r in recipients {
                        tr {
                            td { (r.email) }
                            td { (counts.iter().find(|(id, _)| id == &r.id).map(|(_, n)| *n).unwrap_or(0)) }
                            td { @if r.is_default { span class="badge ok" { "default" } } }
                            td { @if r.is_verified { span class="badge ok" { "yes" } } @else { span class="badge" { "no" } } }
                            td {
                                @if r.pgp_fingerprint.is_some() {
                                    span class="badge ok" { "key set" } " "
                                    a href=(format!("/recipients/{}/pgp", r.id)) { "Manage" }
                                } @else {
                                    a href=(format!("/recipients/{}/pgp", r.id)) { "Add PGP key" }
                                }
                            }
                            td { @if r.active { "active" } @else { "inactive" } }
                            td class="actions" {
                                @if !r.is_default {
                                    form method="post" action=(format!("/recipients/{}/default", r.id)) class="inline" {
                                        input type="hidden" name="_csrf" value=(ctx.csrf);
                                        button type="submit" class="small" { "Make default" }
                                    }
                                }
                                form method="post" action=(format!("/recipients/{}/toggle-verified", r.id)) class="inline" {
                                    input type="hidden" name="_csrf" value=(ctx.csrf);
                                    button type="submit" class="small" { @if r.is_verified { "Mark unverified" } @else { "Mark verified" } }
                                }
                                form method="post" action=(format!("/recipients/{}/toggle", r.id)) class="inline" {
                                    input type="hidden" name="_csrf" value=(ctx.csrf);
                                    button type="submit" class="small" { @if r.active { "Disable" } @else { "Enable" } }
                                }
                                @if !r.is_default {
                                    form method="post" action=(format!("/recipients/{}/delete", r.id)) class="inline" {
                                        input type="hidden" name="_csrf" value=(ctx.csrf);
                                        button type="submit" class="small danger" { "Delete" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn domains_page(
    ctx: &LayoutCtx<'_>,
    domains: &[Domain],
    is_admin: bool,
    cf_onboard_available: bool,
) -> Html {
    let content = html! {
        h1 { "Domains" }
        div class="card" {
            p class="muted" {
                "Each domain must be a zone in this Cloudflare account with Email Routing enabled and its catch-all rule set to send to this Worker. "
                "Mark sending verified after onboarding the domain for Cloudflare Email Sending (or Resend/Brevo)."
            }
            @if is_admin && cf_onboard_available {
                p class="muted" {
                    "Cloudflare API onboarding is configured: use the Onboard button to create/find the zone, enable Email Routing, and point the catch-all rule at "
                    code { "this Worker" } "."
                }
            }
            form method="post" action="/domains/create" class="row" {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                input type="text" name="name" placeholder="example.com";
                label class="check" { input type="checkbox" name="auto_create"; span { "Auto-create aliases on first mail" } }
                label class="check" { input type="checkbox" name="catch_all" checked="checked"; span { "Catch-all" } }
                @if is_admin {
                    label class="check" { input type="checkbox" name="is_shared" checked="checked"; span { "Shared (all users)" } }
                }
                button type="submit" class="primary" { "Add domain" }
            }
        }
        @if domains.is_empty() {
            div class="card" { p class="muted" { "No domains configured." } }
        } @else {
            table class="table" {
                thead { tr { th { "Domain" } th { "Scope" } th { "Auto-create" } th { "Sending verified" } th { "Catch-all" } th { "Cloudflare" } th { "" } } }
                tbody {
                    @for d in domains {
                        tr {
                            td { strong { (d.name) } }
                            td { @if d.is_shared { "shared" } @else { "owned" } }
                            td { @if d.auto_create { "yes" } @else { "no" } }
                            td { @if d.sending_verified { "yes" } @else { "no" } }
                            td { @if d.catch_all { "yes" } @else { "no" } }
                            td {
                                @if let Some(zone) = &d.cloudflare_zone_id {
                                    code { (zone) }
                                    " "
                                }
                                @if d.routing_enabled {
                                    span class="badge ok" { "routing on" }
                                } @else {
                                    span class="badge" { "not onboarded" }
                                }
                            }
                            td class="actions" {
                                @if is_admin && cf_onboard_available && d.cloudflare_zone_id.is_some() {
                                    form method="post" action=(format!("/domains/{}/check-dns", d.id)) class="inline" {
                                        input type="hidden" name="_csrf" value=(ctx.csrf);
                                        button type="submit" class="small" { "Check DNS" }
                                    }
                                }
                                @if is_admin && cf_onboard_available && !d.routing_enabled {
                                    form method="post" action=(format!("/domains/{}/onboard", d.id)) class="inline" {
                                        input type="hidden" name="_csrf" value=(ctx.csrf);
                                        button type="submit" class="small" { "Onboard via Cloudflare" }
                                    }
                                }
                                form method="post" action=(format!("/domains/{}/update", d.id)) class="inline" {
                                    input type="hidden" name="_csrf" value=(ctx.csrf);
                                    input type="hidden" name="preset" value="toggle_auto";
                                    button type="submit" class="small" { @if d.auto_create { "Disable auto-create" } @else { "Enable auto-create" } }
                                }
                                form method="post" action=(format!("/domains/{}/update", d.id)) class="inline" {
                                    input type="hidden" name="_csrf" value=(ctx.csrf);
                                    input type="hidden" name="preset" value="toggle_sending";
                                    button type="submit" class="small" { @if d.sending_verified { "Unmark sending" } @else { "Mark sending verified" } }
                                }
                                @if is_admin || d.owner_user_id.as_deref() == ctx.user.map(|u| u.id.as_str()) || d.is_shared {
                                    @if is_admin {
                                        form method="post" action=(format!("/domains/{}/update", d.id)) class="inline" {
                                            input type="hidden" name="_csrf" value=(ctx.csrf);
                                            input type="hidden" name="preset" value="toggle_shared";
                                            button type="submit" class="small" { @if d.is_shared { "Make owned" } @else { "Make shared" } }
                                        }
                                        form method="post" action=(format!("/domains/{}/delete", d.id)) class="inline" {
                                            input type="hidden" name="_csrf" value=(ctx.csrf);
                                            button type="submit" class="small danger" { "Delete" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn api_keys_page(
    ctx: &LayoutCtx<'_>,
    keys: &[ApiKey],
    new_token: Option<&str>,
    origin: &str,
) -> Html {
    let content = html! {
        h1 { "API Keys" }
        @if let Some(token) = new_token {
            div class="card highlight" {
                h2 { "New API key (shown once)" }
                pre class="token" { (token) }
                p class="muted" { "Copy this key now. It is stored hashed and cannot be displayed again." }
            }
        }
        div class="card" {
            h2 { "Use with browser extensions" }
            p {
                strong { "SimpleLogin extension" } ": Settings → " strong { "Set API URL" } " → " code { (origin) } ", then " strong { "Sign in with API Key" } "."
            }
            p {
                strong { "addy.io extension" } ": Login screen → " strong { "Change Instance" } " → " code { (origin) } ", then either paste an API key or sign in with username/password. Set the domain to one listed in " a href="/domains" { "Domains" } "."
            }
        }
        div class="card" {
            h2 { "Use with Bitwarden / Vaultwarden" }
            p {
                "Bitwarden clients and the Bitwarden web vault bundled with Vaultwarden generate aliases client-side using these same APIs."
            }
            ol class="checklist" {
                li { "In Bitwarden: Generator → Username → Forwarded email alias." }
                li { "SimpleLogin: set " strong { "Self-hosted server URL" } " to " code { (origin) } " and paste an API key created below." }
                li { "Addy.io: set " strong { "Self-hosted server URL" } " to " code { (origin) } ", paste an API key, and choose one of your configured domains." }
            }
            p class="muted" { "No extra server setting is needed in Vaultwarden — the web vault talks to this Worker directly." }
        }
        div class="card" {
            h2 { "Create an API key" }
            form method="post" action="/api-keys/create" class="row" {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                input type="text" name="name" placeholder="Key label (e.g. SimpleLogin Firefox)";
                button type="submit" class="primary" { "Create API key" }
            }
        }
        @if keys.is_empty() {
            div class="card" { p class="muted" { "No API keys yet." } }
        } @else {
            table class="table" {
                thead { tr { th { "Label" } th { "Prefix" } th { "Created" } th { "Last used" } th { "Expires" } th { "Status" } th { "" } } }
                tbody {
                    @for k in keys {
                        tr {
                            td { (k.name.as_deref().unwrap_or("—")) }
                            td { code { (k.token_prefix.as_deref().unwrap_or("—")) } "…" }
                            td { (format_datetime(k.created_at, false)) }
                            td { (k.last_used_at.map(|t| format_datetime(t, false)).unwrap_or_else(|| "—".into())) }
                            td { (k.expires_at.map(|t| format_datetime(t, false)).unwrap_or_else(|| "never".into())) }
                            td { @if k.revoked_at.is_some() { span class="badge err" { "revoked" } } @else { span class="badge ok" { "active" } } }
                            td class="actions" {
                                @if k.revoked_at.is_none() {
                                    form method="post" action=(format!("/api-keys/{}/revoke", k.id)) class="inline" {
                                        input type="hidden" name="_csrf" value=(ctx.csrf);
                                        button type="submit" class="small danger" { "Revoke" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn users_page(ctx: &LayoutCtx<'_>, users: &[User]) -> Html {
    let content = html! {
        h1 { "Users" }
        div class="card" {
            h2 { "Create user" }
            form method="post" action="/users/create" {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                label { "Email" } input type="email" name="email" required;
                label { "Username" } input type="text" name="username";
                label { "Name" } input type="text" name="name";
                label { "Password" } input type="password" name="password" required;
                label class="check" { input type="checkbox" name="is_admin"; span { "Administrator" } }
                button type="submit" class="primary" { "Create user" }
            }
        }
        table class="table" {
            thead { tr { th { "Email" } th { "Username" } th { "Name" } th { "Role" } th { "Created" } th { "" } } }
            tbody {
                @for u in users {
                    tr {
                        td { (u.email) }
                        td { (u.username.as_deref().unwrap_or("—")) }
                        td { (u.name.as_deref().unwrap_or("—")) }
                        td { @if u.is_admin { span class="badge ok" { "admin" } } @else { "user" } }
                        td { (format_datetime(u.created_at, false)) }
                        td class="actions" {
                            form method="post" action=(format!("/users/{}/admin", u.id)) class="inline" {
                                input type="hidden" name="_csrf" value=(ctx.csrf);
                                button type="submit" class="small" { @if u.is_admin { "Revoke admin" } @else { "Make admin" } }
                            }
                            form method="post" action=(format!("/users/{}/reset", u.id)) class="inline row" {
                                input type="hidden" name="_csrf" value=(ctx.csrf);
                                input type="password" name="password" placeholder="new password";
                                button type="submit" class="small" { "Reset" }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

#[allow(clippy::too_many_arguments)]
pub fn settings_page(
    ctx: &LayoutCtx<'_>,
    settings: &UserSettings,
    domains: &[Domain],
    provider: &str,
    outbound_capable: bool,
    has_send_email: bool,
    hasher: &str,
    r2_available: bool,
) -> Html {
    let content = html! {
        h1 { "Settings" }
        div class="grid two" {
            section class="card" {
                h2 { "User settings" }
                form method="post" action="/settings" {
                    input type="hidden" name="_csrf" value=(ctx.csrf);
                    label { "Default alias generator" }
                    select name="alias_generator" {
                        @for opt in ["uuid", "word", "random_characters", "random_words", "random_noun"] {
                            option value=(opt) selected[settings.alias_generator == opt] { (opt) }
                        }
                    }
                    label { "Sender display format" }
                    select name="sender_format" {
                        @for opt in ["AT", "A", "NAME_ONLY", "AT_ONLY", "NO_NAME"] {
                            option value=(opt) selected[settings.sender_format == opt] { (opt) }
                        }
                    }
                    label { "Default domain" }
                    select name="default_domain_id" {
                        option value="" { "(first available)" }
                        @for d in domains {
                            option value=(d.id) selected[settings.default_domain_id.as_deref() == Some(d.id.as_str())] { (d.name) }
                        }
                    }
                    hr;
                    input type="hidden" name="archive_form" value="1";
                    label class="check" {
                        input type="checkbox" name="archive_enabled" checked[settings.archive_enabled];
                        span { "Archive messages in the web inbox (R2)" }
                    }
                    label { "Archive retention" }
                    select name="archive_retention_days" {
                        @for opt in [(7i64, "7 days"), (30, "30 days"), (90, "90 days"), (180, "180 days"), (365, "365 days"), (730, "2 years")] {
                            option value=(opt.0) selected[settings.archive_retention_days == opt.0] { (opt.1) }
                        }
                    }
                    p class="muted" { "Archiving is opt-in; raw messages are stored privately in your Cloudflare R2 bucket and expired messages are purged by the daily cron." }
                    button type="submit" class="primary" { "Save settings" }
                }
            }
            section class="card" {
                h2 { "Instance status" }
                dl class="kv" {
                    dt { "Outbound provider" } dd { (provider) }
                    dt { "Rewrites / replies" } dd { @if outbound_capable { "enabled" } @else { "forward-only" } }
                    dt { "Cloudflare send_email binding" } dd { @if has_send_email { "present" } @else { "not configured" } }
                    dt { "Mail archive (MAIL_R2 binding)" } dd { @if r2_available { "available" } @else { "not configured" } }
                    dt { "Password hashing" } dd { (hasher) }
                }
                p class="muted" {
                    "Configure provider secrets with " code { "wrangler secret put APP_SECRET" } ", "
                    code { "RESEND_API_KEY" } ", or " code { "BREVO_API_KEY" } " and set " code { "OUTBOUND_PROVIDER" } " in wrangler.toml."
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn messages_page(ctx: &LayoutCtx<'_>, activities: &[Activity]) -> Html {
    let content = html! {
        h1 { "Activity" }
        p class="muted" { "Metadata for recent forwards, replies, sends, and blocks. Enable the opt-in inbox archive to keep message contents." }
        @if activities.is_empty() {
            div class="card" { p class="muted" { "No activity yet." } }
        } @else {
            table class="table" {
                thead { tr { th { "When" } th { "Action" } th { "From" } th { "To" } th { "Reverse alias" } } }
                tbody {
                    @for act in activities {
                        tr {
                            td { (format_datetime(act.timestamp, false)) }
                            td { (act.action) }
                            td { (act.sender.as_deref().unwrap_or("—")) }
                            td { (act.recipient.as_deref().unwrap_or("—")) }
                            td { (act.reverse_alias.as_deref().unwrap_or("—")) }
                        }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn account_page(
    ctx: &LayoutCtx<'_>,
    user: &User,
    passkeys: &[Passkey],
    error: Option<&str>,
) -> Html {
    let content = html! {
        h1 { "Account" }
        @if let Some(e) = error {
            div class="flash err" { (e) }
        }
        div class="grid two" {
            div class="card" {
                h2 { "Profile and password" }
                form method="post" action="/account" {
                    input type="hidden" name="_csrf" value=(ctx.csrf);
                    label { "Email" } input type="text" value=(user.email) disabled="disabled";
                    label { "Name" } input type="text" name="name" value=(field_value(user.name.as_deref()));
                    label { "Username" } input type="text" name="username" value=(field_value(user.username.as_deref()));
                    hr;
                    label { "Current password (required to change password)" }
                    input type="password" name="current_password" autocomplete="current-password";
                    label { "New password" }
                    input type="password" name="new_password" autocomplete="new-password";
                    button type="submit" class="primary" { "Save account" }
                }
            }
            div class="card" {
                h2 { "Passkeys (WebAuthn / FIDO2)" }
                p class="muted" { "Sign in to the web UI with a device passkey, fingerprint, or security key. Passkeys work over HTTPS or localhost." }
                @if !passkeys.is_empty() {
                    table class="table compact" {
                        thead { tr { th { "Name" } th { "Created" } th { "Last used" } th { "" } } }
                        tbody {
                            @for pk in passkeys {
                                tr {
                                    td { (pk.name.as_deref().unwrap_or("Passkey")) " " @if pk.backed_up { span class="badge" { "synced" } } }
                                    td { (format_datetime(pk.created_at, false)) }
                                    td { (pk.last_used_at.map(|t| format_datetime(t, false)).unwrap_or_else(|| "—".into())) }
                                    td class="actions" {
                                        form method="post" action=(format!("/account/passkeys/{}/delete", pk.id)) class="inline" {
                                            input type="hidden" name="_csrf" value=(ctx.csrf);
                                            button type="submit" class="small danger" { "Remove" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } @else {
                    p class="muted" { "No passkeys registered yet." }
                }
                div class="row" {
                    input type="text" id="passkey-name" placeholder="Passkey name (e.g. MacBook)";
                    button type="button" id="passkey-register" class="primary" { "Add passkey" }
                }
                div id="passkey-error" class="flash err" hidden="" {}
            }
            div class="card" {
                h2 { "Two-factor authentication (TOTP)" }
                @if user.totp_enabled {
                    p { span class="badge ok" { "enabled" } " Authenticator-app codes are required for password logins and browser-extension logins." }
                    form method="post" action="/account/mfa/disable" {
                        input type="hidden" name="_csrf" value=(ctx.csrf);
                        label { "Authenticator code or current password" }
                        input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" placeholder="123456";
                        label { "Or current password" }
                        input type="password" name="current_password" autocomplete="current-password";
                        button type="submit" class="danger" { "Disable two-factor authentication" }
                    }
                } @else {
                    p class="muted" { "Protect password logins and the SimpleLogin/addy.io browser extensions with an authenticator app." }
                    form method="post" action="/account/mfa/setup" {
                        input type="hidden" name="_csrf" value=(ctx.csrf);
                        button type="submit" class="primary" { "Set up authenticator app" }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn simple_page(title: &str, heading: &str, body: Html) -> Html {
    let ctx = LayoutCtx {
        title,
        user: None,
        active: "",
        outbound: "",
        flash: None,
        csrf: "",
    };
    let content = html! {
        div class="card narrow" {
            h1 { (heading) }
            (body)
        }
    };
    layout(&ctx, content)
}

pub fn error_page(heading: &str, message: &str) -> Html {
    let body = html! { p class="muted" { (message) } p { a href="/" { "Back to dashboard" } } };
    simple_page(heading, heading, body)
}

fn format_bytes(size: i64) -> String {
    if size < 1024 {
        format!("{} B", size)
    } else if size < 1024 * 1024 {
        format!("{:.1} KiB", size as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", size as f64 / (1024.0 * 1024.0))
    }
}

pub fn inbox_page(
    ctx: &LayoutCtx<'_>,
    settings: &UserSettings,
    messages: &[ArchivedMessage],
    search: &str,
    r2_available: bool,
    count: i64,
    total_bytes: i64,
) -> Html {
    let content = html! {
        h1 { "Inbox" }
        form method="get" action="/inbox" class="row" {
            input type="text" name="q" value=(search) placeholder="Search subject, sender, recipient, alias";
            button type="submit" { "Search" }
            @if !search.is_empty() { a class="button" href="/inbox" { "Clear" } }
        }
        @if !r2_available {
            div class="flash err" {
                "Archive storage is not configured. Add an R2 bucket binding named MAIL_R2 in wrangler.toml and create the bucket to enable archiving."
            }
        }
        div class="card" {
            h2 { "Archive settings" }
            p class="muted" {
                "Archiving is opt-in. When enabled, forwarded mail and replies from aliases are stored as raw RFC 822 messages in R2 and shown here. "
                (count) " message(s), " (format_bytes(total_bytes)) " stored."
            }
            form method="post" action="/settings" class="row" {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                input type="hidden" name="archive_form" value="1";
                label class="check" {
                    input type="checkbox" name="archive_enabled" checked[settings.archive_enabled];
                    span { "Enable archive and web inbox" }
                }
                select name="archive_retention_days" {
                    @for opt in [(7i64, "7 days"), (30, "30 days"), (90, "90 days"), (180, "180 days"), (365, "365 days"), (730, "2 years")] {
                        option value=(opt.0) selected[settings.archive_retention_days == opt.0] { (opt.1) }
                    }
                }
                button type="submit" class="primary" { "Save" }
            }
            @if !messages.is_empty() {
                form method="post" action="/inbox/clear" class="inline" {
                    input type="hidden" name="_csrf" value=(ctx.csrf);
                    button type="submit" class="small danger" { "Delete all archived messages" }
                }
            }
        }
        @if !settings.archive_enabled {
            div class="card" {
                p class="muted" { "Archiving is currently disabled. Enable it above to keep copies of messages routed through your aliases." }
                p class="muted" { "Email activity metadata is still visible under " a href="/messages" { "Activity" } "." }
            }
        } @else if messages.is_empty() {
            div class="card" { p class="muted" { "No archived messages yet." } }
        } @else {
            table class="table" {
                thead {
                    tr { th { "Stored" } th { "Alias" } th { "Subject" } th { "From → To" } th { "Action" } th { "Size" } th { "" } }
                }
                tbody {
                    @for m in messages {
                        tr {
                            td { (format_datetime(m.created_at, false)) }
                            td { (m.alias_email.as_deref().unwrap_or("—")) }
                            td { a href=(format!("/inbox/{}", m.id)) { (m.subject.as_deref().unwrap_or("(no subject)")) } }
                            td class="muted" {
                                (m.sender.as_deref().unwrap_or("—")) " → " (m.recipient.as_deref().unwrap_or("—"))
                            }
                            td { span class="badge" { (m.direction) " " (m.action) } }
                            td {
                                (format_bytes(m.size))
                                @if m.has_attachments { " · attachments" }
                            }
                            td class="actions" {
                                form method="post" action=(format!("/inbox/{}/delete", m.id)) class="inline" {
                                    input type="hidden" name="_csrf" value=(ctx.csrf);
                                    button type="submit" class="small danger" { "Delete" }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn inbox_detail_page(
    ctx: &LayoutCtx<'_>,
    msg: &ArchivedMessage,
    parsed: Option<&ParsedEmail>,
    raw_available: bool,
) -> Html {
    let content = html! {
        p class="crumbs" { a href="/inbox" { "← Inbox" } }
        h1 { (msg.subject.as_deref().unwrap_or("(no subject)")) }
        div class="card" {
            dl class="kv" {
                dt { "Alias" } dd { (msg.alias_email.as_deref().unwrap_or("—")) }
                dt { "Direction / action" } dd { (msg.direction) " / " (msg.action) }
                dt { "From" } dd { (msg.sender.as_deref().unwrap_or("—")) }
                dt { "To" } dd { (msg.recipient.as_deref().unwrap_or("—")) }
                dt { "Stored" } dd { (format_datetime(msg.created_at, true)) }
                dt { "Expires" } dd { (msg.expires_at.map(|t| format_datetime(t, true)).unwrap_or_else(|| "never".into())) }
                dt { "Size" } dd { (format_bytes(msg.size)) }
            }
            div class="row" {
                @if raw_available {
                    a class="button" href=(format!("/inbox/{}/raw", msg.id)) { "Download .eml" }
                }
                form method="post" action=(format!("/inbox/{}/delete", msg.id)) class="inline" {
                    input type="hidden" name="_csrf" value=(ctx.csrf);
                    button type="submit" class="small danger" { "Delete" }
                }
            }
        }
        @if !raw_available {
            div class="flash err" { "Archived content is unavailable (R2 binding missing or object expired)." }
        } @else if let Some(p) = parsed {
            @if let Some(text) = &p.text {
                section class="card" {
                    h2 { "Plain text" }
                    pre class="mailtext" { (text) }
                }
            }
            @if p.html.is_some() {
                section class="card" {
                    h2 { "HTML" }
                    p class="muted" { "Rendered in a sandboxed frame with scripts and remote content blocked." }
                    iframe
                        class="mailframe"
                        src=(format!("/inbox/{}/html", msg.id))
                        sandbox=""
                        referrerpolicy="no-referrer"
                        loading="lazy"
                        title="Archived message HTML" {}
                }
            }
            @if !p.attachments.is_empty() {
                section class="card" {
                    h2 { "Attachments" }
                    table class="table compact" {
                        thead { tr { th { "File" } th { "Type" } th { "Size" } th { "" } } }
                        tbody {
                            @for (i, att) in p.attachments.iter().enumerate() {
                                tr {
                                    td { (att.filename) }
                                    td { (att.content_type) }
                                    td { (format_bytes(att.data.len() as i64)) }
                                    td { a href=(format!("/inbox/{}/attachment/{}", msg.id, i)) { "Download" } }
                                }
                            }
                        }
                    }
                }
            }
        } @else {
            div class="flash err" { "Could not parse the archived message." }
        }
    };
    layout(ctx, content)
}

pub fn mfa_setup_page(ctx: &LayoutCtx<'_>, secret: &str, uri: &str, error: Option<&str>) -> Html {
    let content = html! {
        p class="crumbs" { a href="/account" { "← Account" } }
        h1 { "Set up two-factor authentication" }
        @if let Some(err) = error {
            div class="flash err" { (err) }
        }
        div class="card narrow" {
            p { "1. Add this secret to your authenticator app (or use the otpauth URI below)." }
            pre class="token" { (secret) }
            p class="muted" { "otpauth URI:" }
            pre class="token" { (uri) }
            p { "2. Enter the 6-digit code from the app to confirm and enable." }
            form method="post" action="/account/mfa/enable" {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                label { "Authenticator code" }
                input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required="required" autofocus="autofocus";
                button type="submit" class="primary" { "Enable 2FA" }
            }
        }
    };
    layout(ctx, content)
}

pub fn pgp_key_page(ctx: &LayoutCtx<'_>, recipient: &Recipient, error: Option<&str>) -> Html {
    let content = html! {
        p class="crumbs" { a href="/recipients" { "← Recipients" } }
        h1 { "PGP key for " (recipient.email) }
        @if let Some(err) = error {
            div class="flash err" { (err) }
        }
        div class="card" {
            @if let Some(fp) = &recipient.pgp_fingerprint {
                p { "Current fingerprint: " code { (fp) } }
            } @else {
                p class="muted" { "No PGP key configured for this recipient." }
            }
            p class="muted" {
                "When a key is configured, forwarded mail to this recipient is encrypted as RFC 3156 PGP/MIME "
                "(requires the Cloudflare send_email binding; disable per alias with the alias setting)."
            }
            form method="post" action=(format!("/recipients/{}/pgp", recipient.id)) {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                label { "ASCII-armored public key" }
                textarea name="pgp_public_key" rows="10" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----";
                div class="row" {
                    button type="submit" class="primary" { "Save PGP key" }
                    @if recipient.pgp_public_key.is_some() {
                        button type="submit" name="remove" value="1" class="danger" { "Remove key" }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn contact_pgp_page(
    ctx: &LayoutCtx<'_>,
    contact: &Contact,
    alias_email: Option<&str>,
    error: Option<&str>,
) -> Html {
    let back = format!("/aliases/{}", contact.alias_id);
    let content = html! {
        p class="crumbs" { a href=(back) { "← Alias" } }
        h1 { "PGP key for contact " (contact.email) }
        @if let Some(email) = alias_email {
            p class="muted" { "Alias: " (email) }
        }
        @if let Some(err) = error {
            div class="flash err" { (err) }
        }
        div class="card" {
            @if let Some(fp) = &contact.pgp_fingerprint {
                p { "Current fingerprint: " code { (fp) } }
            } @else {
                p class="muted" { "No PGP key configured for this contact." }
            }
            p class="muted" {
                "When a key is configured, replies and send-from messages to this contact via the reverse alias are encrypted as RFC 3156 PGP/MIME "
                "(requires the Cloudflare send_email binding; disabled when PGP is turned off on the alias)."
            }
            form method="post" action=(format!("/contacts/{}/pgp", contact.id)) {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                label { "ASCII-armored public key" }
                textarea name="pgp_public_key" rows="10" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----";
                div class="row" {
                    button type="submit" class="primary" { "Save PGP key" }
                    @if contact.pgp_public_key.is_some() {
                        button type="submit" name="remove" value="1" class="danger" { "Remove key" }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn forgot_page(error: Option<&str>) -> Html {
    let ctx = LayoutCtx {
        title: "Forgot password",
        user: None,
        active: "",
        outbound: "",
        flash: error.map(|e| (e, false)),
        csrf: "",
    };
    let content = html! {
        div class="card narrow" {
            h1 { "Reset your password" }
            p class="muted" { "Enter your account email and we'll send a reset link if the account exists." }
            form method="post" action="/forgot" {
                label { "Email" }
                input type="email" name="email" autocomplete="email" required="required" autofocus="autofocus";
                button type="submit" class="primary" { "Send reset link" }
            }
            p class="muted" { a href="/login" { "Back to sign in" } }
        }
    };
    layout(&ctx, content)
}

pub fn reset_page(token: &str, error: Option<&str>) -> Html {
    let ctx = LayoutCtx {
        title: "Reset password",
        user: None,
        active: "",
        outbound: "",
        flash: error.map(|e| (e, false)),
        csrf: "",
    };
    let content = html! {
        div class="card narrow" {
            h1 { "Choose a new password" }
            form method="post" action="/reset" {
                input type="hidden" name="token" value=(token);
                label { "New password (min 8 characters)" }
                input type="password" name="password" minlength="8" autocomplete="new-password" required="required" autofocus="autofocus";
                button type="submit" class="primary" { "Update password" }
            }
        }
    };
    layout(&ctx, content)
}

pub fn labels_page(ctx: &LayoutCtx<'_>, labels: &[Label]) -> Html {
    let content = html! {
        h1 { "Labels" }
        div class="card" {
            h2 { "Create label" }
            form method="post" action="/labels/create" class="row" {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                input type="text" name="name" placeholder="Label name" required="required";
                input type="text" name="colour" value="#6b7280" placeholder="#hex";
                button type="submit" class="primary" { "Create label" }
            }
        }
        @if labels.is_empty() {
            div class="card" { p class="muted" { "No labels yet." } }
        } @else {
            table class="table" {
                thead { tr { th { "Label" } th { "Colour" } th { "Created" } th { "" } } }
                tbody {
                    @for l in labels {
                        tr {
                            td { span class="badge" style=(format!("background:{}", l.colour)) { (l.name) } }
                            td { form method="post" action=(format!("/labels/{}/update", l.id)) class="row" {
                                input type="hidden" name="_csrf" value=(ctx.csrf);
                                input type="color" name="colour" value=(l.colour);
                                button type="submit" class="small" { "Update colour" }
                            } }
                            td { (format_datetime(l.created_at, false)) }
                            td class="actions" {
                                form method="post" action=(format!("/labels/{}/delete", l.id)) class="inline" {
                                    input type="hidden" name="_csrf" value=(ctx.csrf);
                                    button type="submit" class="small danger" { "Delete" }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}

pub fn blocklist_page(ctx: &LayoutCtx<'_>, rules: &[BlockRule]) -> Html {
    let content = html! {
        h1 { "Blocklist" }
        div class="card" {
            p class="muted" { "Matching senders are accepted then dropped before forwarding; blocks are recorded in Activity." }
            form method="post" action="/blocklist/create" class="row" {
                input type="hidden" name="_csrf" value=(ctx.csrf);
                select name="type" {
                    option value="email" { "Email" }
                    option value="domain" { "Domain" }
                }
                input type="text" name="value" placeholder="spam@example.com or example.com" required="required";
                button type="submit" class="primary" { "Add rule" }
            }
        }
        @if rules.is_empty() {
            div class="card" { p class="muted" { "Blocklist is empty." } }
        } @else {
            table class="table" {
                thead { tr { th { "Type" } th { "Value" } th { "Blocked" } th { "Last blocked" } th { "" } } }
                tbody {
                    @for r in rules {
                        tr {
                            td { (r.rule_type) }
                            td { code { (r.value) } }
                            td { (r.blocked) }
                            td { (r.last_blocked_at.map(|t| format_datetime(t, false)).unwrap_or_else(|| "—".into())) }
                            td class="actions" {
                                form method="post" action=(format!("/blocklist/{}/delete", r.id)) class="inline" {
                                    input type="hidden" name="_csrf" value=(ctx.csrf);
                                    button type="submit" class="small danger" { "Delete" }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(ctx, content)
}
