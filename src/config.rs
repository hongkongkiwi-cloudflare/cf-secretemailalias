use worker::Env;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    Cloudflare,
    Resend,
    Brevo,
    None,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderKind::Cloudflare => "cloudflare",
            ProviderKind::Resend => "resend",
            ProviderKind::Brevo => "brevo",
            ProviderKind::None => "none",
        }
    }

    pub fn can_send_arbitrary(&self) -> bool {
        !matches!(self, ProviderKind::None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordHasherKind {
    Argon2id,
    Pbkdf2,
}

impl PasswordHasherKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "argon2" | "argon2id" => Some(Self::Argon2id),
            "pbkdf2" => Some(Self::Pbkdf2),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub app_secret: String,
    pub alias_domain: Option<String>,
    pub outbound_provider: ProviderKind,
    pub resend_api_key: Option<String>,
    pub brevo_api_key: Option<String>,
    pub has_send_email_binding: bool,
    pub strip_trackers: bool,
    pub cookie_secure: bool,
    pub password_hasher: PasswordHasherKind,
    pub registration_open: bool,
    pub r2_available: bool,
    pub cloudflare_api_token: Option<String>,
    pub cloudflare_account_id: Option<String>,
    pub worker_name: String,
}

impl Config {
    pub fn from_env(env: &Env) -> Self {
        let var = |key: &str| -> Option<String> {
            env.var(key)
                .ok()
                .map(|v| v.to_string())
                .filter(|s| !s.trim().is_empty())
        };
        let secret = |key: &str| -> Option<String> {
            env.secret(key)
                .ok()
                .map(|v| v.to_string())
                .filter(|s| !s.trim().is_empty())
        };

        let resend_api_key = secret("RESEND_API_KEY");
        let brevo_api_key = secret("BREVO_API_KEY");
        let has_send_email_binding = env.send_email("EMAIL").is_ok();
        let r2_available = env.bucket("MAIL_R2").is_ok();

        let requested = var("OUTBOUND_PROVIDER")
            .unwrap_or_else(|| "auto".to_string())
            .to_ascii_lowercase();
        let outbound_provider = match requested.as_str() {
            "cloudflare" | "cf" | "email_binding" => {
                if has_send_email_binding {
                    ProviderKind::Cloudflare
                } else {
                    ProviderKind::None
                }
            }
            "resend" => {
                if resend_api_key.is_some() {
                    ProviderKind::Resend
                } else {
                    ProviderKind::None
                }
            }
            "brevo" => {
                if brevo_api_key.is_some() {
                    ProviderKind::Brevo
                } else {
                    ProviderKind::None
                }
            }
            "none" | "forward-only" | "off" => ProviderKind::None,
            _ => {
                if has_send_email_binding {
                    ProviderKind::Cloudflare
                } else if resend_api_key.is_some() {
                    ProviderKind::Resend
                } else if brevo_api_key.is_some() {
                    ProviderKind::Brevo
                } else {
                    ProviderKind::None
                }
            }
        };

        let app_secret = secret("APP_SECRET")
            .or_else(|| var("APP_SECRET"))
            .unwrap_or_else(|| "dev-insecure-change-me".to_string());

        let bool_var = |key: &str, default: bool| -> bool {
            var(key)
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
                .unwrap_or(default)
        };

        let password_hasher = var("PASSWORD_HASHER")
            .and_then(|v| PasswordHasherKind::parse(&v))
            .unwrap_or(PasswordHasherKind::Argon2id);

        Config {
            app_secret,
            alias_domain: var("ALIAS_DOMAIN").or_else(|| secret("ALIAS_DOMAIN")),
            outbound_provider,
            resend_api_key,
            brevo_api_key,
            has_send_email_binding,
            strip_trackers: bool_var("STRIP_TRACKERS", true),
            cookie_secure: bool_var("COOKIE_SECURE", true),
            password_hasher,
            registration_open: bool_var("REGISTRATION_OPEN", false),
            r2_available,
            cloudflare_api_token: secret("CLOUDFLARE_API_TOKEN")
                .or_else(|| var("CLOUDFLARE_API_TOKEN")),
            cloudflare_account_id: var("CLOUDFLARE_ACCOUNT_ID")
                .or_else(|| secret("CLOUDFLARE_ACCOUNT_ID")),
            worker_name: var("WORKER_NAME").unwrap_or_else(|| "cf-secretemailalias".to_string()),
        }
    }

    pub fn outbound_capable(&self) -> bool {
        self.outbound_provider.can_send_arbitrary()
    }
}

#[derive(Clone)]
pub struct App {
    pub env: Env,
    pub config: Config,
}

impl App {
    pub fn new(env: Env) -> Self {
        let config = Config::from_env(&env);
        App { env, config }
    }
}
