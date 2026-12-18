use serde::{Deserialize, Deserializer, Serialize};

fn de_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::Bool(v) => Ok(v),
        serde_json::Value::Number(n) => Ok(n.as_i64().unwrap_or(0) != 0),
        serde_json::Value::Null => Ok(false),
        _ => Err(serde::de::Error::custom("expected bool or integer")),
    }
}

fn de_bool_opt<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Bool(v)) => Ok(Some(v)),
        Some(serde_json::Value::Number(n)) => Ok(Some(n.as_i64().unwrap_or(0) != 0)),
        _ => Err(serde::de::Error::custom("expected bool or integer")),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct User {
    pub id: String,
    pub email: String,
    pub username: Option<String>,
    pub name: Option<String>,
    pub password_hash: Option<String>,
    pub password_algo: Option<String>,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_admin: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_premium: bool,
    pub totp_secret: Option<String>,
    #[serde(default, deserialize_with = "de_bool")]
    pub totp_enabled: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub email_verified: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

fn default_archive_retention_days() -> i64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UserSettings {
    pub user_id: String,
    pub alias_generator: String,
    pub random_alias_suffix: String,
    pub default_domain_id: Option<String>,
    pub sender_format: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub notification: bool,
    pub theme: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub archive_enabled: bool,
    #[serde(default = "default_archive_retention_days")]
    pub archive_retention_days: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ApiKey {
    pub id: String,
    pub user_id: String,
    pub name: Option<String>,
    pub token_hash: String,
    pub token_prefix: Option<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Domain {
    pub id: String,
    #[serde(default)]
    pub num_id: Option<i64>,
    pub name: String,
    pub display_name: Option<String>,
    pub owner_user_id: Option<String>,
    pub description: Option<String>,
    pub from_name: Option<String>,
    pub auto_create_regex: Option<String>,
    pub default_recipient_id: Option<String>,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_shared: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_verified: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub catch_all: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub auto_create: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub random_prefix_generation: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub sending_verified: bool,
    pub cloudflare_zone_id: Option<String>,
    #[serde(default, deserialize_with = "de_bool")]
    pub routing_enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Recipient {
    pub id: String,
    #[serde(default)]
    pub num_id: Option<i64>,
    pub user_id: String,
    pub email: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_default: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_verified: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub can_reply_send: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub active: bool,
    pub pgp_public_key: Option<String>,
    pub pgp_fingerprint: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RecipientRef {
    pub id: String,
    #[serde(default)]
    pub num_id: Option<i64>,
    pub email: String,
    #[serde(default)]
    pub pgp_public_key: Option<String>,
    #[serde(default)]
    pub pgp_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Label {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub colour: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ContactRef {
    pub email: String,
    pub name: Option<String>,
    pub reverse_alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ActivitySummary {
    pub action: String,
    pub contact: Option<ContactRef>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Alias {
    pub id: String,
    #[serde(default)]
    pub num_id: Option<i64>,
    pub user_id: String,
    pub email: String,
    pub local_part: String,
    pub domain: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub pinned: bool,
    pub note: Option<String>,
    pub description: Option<String>,
    pub from_name: Option<String>,
    #[serde(default, deserialize_with = "de_bool_opt")]
    pub disable_pgp: Option<bool>,
    #[serde(default, deserialize_with = "de_bool")]
    pub attached_recipients_only: bool,
    pub nb_block: i64,
    pub nb_forward: i64,
    pub nb_reply: i64,
    pub nb_sent: i64,
    pub last_blocked_at: Option<i64>,
    pub last_forwarded_at: Option<i64>,
    pub last_replied_at: Option<i64>,
    pub last_sent_at: Option<i64>,
    pub hostname: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
    #[serde(default)]
    pub recipients: Vec<RecipientRef>,
    #[serde(default)]
    pub labels: Vec<Label>,
    #[serde(default)]
    pub latest_activity: Option<ActivitySummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Contact {
    pub id: String,
    #[serde(default)]
    pub num_id: Option<i64>,
    pub alias_id: String,
    pub user_id: String,
    pub email: String,
    pub name: Option<String>,
    pub reverse_alias_token: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub block_forward: bool,
    pub pgp_public_key: Option<String>,
    pub pgp_fingerprint: Option<String>,
    pub last_email_sent_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Activity {
    pub id: i64,
    pub alias_id: Option<String>,
    pub contact_id: Option<String>,
    pub action: String,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub reverse_alias: Option<String>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArchivedMessage {
    pub id: String,
    pub user_id: String,
    pub alias_id: Option<String>,
    pub alias_email: Option<String>,
    pub direction: String,
    pub action: String,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub subject: Option<String>,
    pub message_id: Option<String>,
    pub r2_key: String,
    pub size: i64,
    #[serde(default, deserialize_with = "de_bool")]
    pub has_attachments: bool,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Passkey {
    pub id: String,
    pub user_id: String,
    pub credential_id: String,
    pub name: Option<String>,
    pub alg: i64,
    pub public_key: String,
    pub sign_count: i64,
    pub aaguid: Option<String>,
    pub transports: Option<String>,
    #[serde(default, deserialize_with = "de_bool")]
    pub backed_up: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BlockRule {
    pub id: String,
    pub user_id: String,
    pub rule_type: String,
    pub value: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub blocked: bool,
    pub last_blocked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WebSession {
    pub id: String,
    pub user_id: String,
    pub token_hash: String,
    pub csrf_token: String,
    pub expires_at: i64,
    pub created_at: i64,
}
