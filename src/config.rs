//! Instance configuration.
//!
//! Values come from (lowest to highest priority): built-in defaults, a TOML
//! file, then environment variables prefixed with `DCB__` where `__`
//! separates nested keys (for example `DCB__LIMITS__MESSAGE_LENGTH=4000`).

use figment::{
    providers::{Env, Format, Serialized, Toml},
    Figment,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

mod app_widgets;
mod discovery;
mod mail;
pub use app_widgets::{AppWidgetsConfig, WidgetLayoutComponent, WidgetLayoutDefinition, WidgetLayoutField, PRESENTATION_TYPES as WIDGET_PRESENTATION_TYPES, SURFACES as WIDGET_SURFACES};
pub use discovery::{DiscoveryCategory, DiscoveryConfig};
pub use mail::MailConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub instance: InstanceConfig,
    /// Which roles this process runs: any of "api", "gateway", "cdn", "voice".
    pub roles: Vec<String>,
    pub api: ApiConfig,
    pub gateway: GatewayConfig,
    pub cdn: CdnConfig,
    pub database: DatabaseConfig,
    pub bus: BusConfig,
    pub snowflake: SnowflakeConfig,
    pub security: SecurityConfig,
    pub registration: RegistrationConfig,
    pub limits: LimitsConfig,
    pub rate_limits: RateLimitConfig,
    pub features: FeaturesConfig,
    pub embeds: EmbedsConfig,
    pub search: SearchConfig,
    pub discovery: DiscoveryConfig,
    pub app_widgets: AppWidgetsConfig,
    pub mail: MailConfig,
    pub voice: VoiceConfig,
    pub applications: ApplicationsConfig,
    pub automod: AutomodConfig,
    pub sms: SmsConfig,
    pub admin: AdminConfig,
    pub e2ee: E2eeConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            instance: InstanceConfig::default(),
            roles: vec!["api".into(), "gateway".into(), "cdn".into(), "voice".into()],
            api: ApiConfig::default(),
            gateway: GatewayConfig::default(),
            cdn: CdnConfig::default(),
            database: DatabaseConfig::default(),
            bus: BusConfig::default(),
            snowflake: SnowflakeConfig::default(),
            security: SecurityConfig::default(),
            registration: RegistrationConfig::default(),
            limits: LimitsConfig::default(),
            rate_limits: RateLimitConfig::default(),
            features: FeaturesConfig::default(),
            embeds: EmbedsConfig::default(),
            search: SearchConfig::default(),
            discovery: DiscoveryConfig::default(),
            app_widgets: AppWidgetsConfig::default(),
            mail: MailConfig::default(),
            voice: VoiceConfig::default(),
            applications: ApplicationsConfig::default(),
            automod: AutomodConfig::default(),
            sms: SmsConfig::default(),
            admin: AdminConfig::default(),
            e2ee: E2eeConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InstanceConfig {
    pub name: String,
    pub description: String,
    /// ISO 3166-1 alpha-2 code reported to clients as their country.
    pub country_code: String,
}

impl Default for InstanceConfig {
    fn default() -> Self {
        Self {
            name: "dcb".into(),
            description: "A self-hosted Discord-compatible server".into(),
            country_code: "US".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    pub bind: String,
    /// Public base URL of the API, without `/api` (e.g. `https://chat.example.com`).
    pub public_url: String,
    /// API versions that are answered. Others return 400 like Discord does.
    pub versions: Vec<u8>,
    /// Version used when the path has no `/v{n}`.
    pub default_version: u8,
    /// Allowed CORS origins; `["*"]` allows any.
    pub cors_origins: Vec<String>,
    /// Ignored. It used to answer unknown routes with `200 []`; unknown routes are
    /// always a Discord-style 404 now. Kept so old config files still load.
    pub stub_unknown_routes: bool,
    /// Log every route that returned an error, to find gaps in compatibility.
    pub log_unhandled_routes: bool,
    /// Serve the gateway, CDN and voice WebSocket on the API's port too (one
    /// tunnel or proxy covers everything).
    pub single_port: bool,
    /// Serve `/metrics` (Prometheus text) on every listener. `/healthz` and `/readyz`
    /// are always served.
    pub metrics: bool,
    /// On SIGTERM or Ctrl-C: how long to wait for open requests to finish after
    /// gateway clients were told to reconnect, before exiting anyway.
    pub shutdown_grace_secs: u64,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:8080".into(),
            public_url: "http://localhost:8080".into(),
            versions: vec![6, 7, 8, 9, 10],
            default_version: 9,
            cors_origins: vec!["*".into()],
            stub_unknown_routes: false,
            log_unhandled_routes: true,
            single_port: false,
            metrics: true,
            shutdown_grace_secs: 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayConfig {
    pub bind: String,
    /// Public WebSocket URL handed to clients (e.g. `wss://gateway.example.com`).
    pub public_url: String,
    pub heartbeat_interval_ms: u64,
    /// How many dispatches are kept per session for resuming.
    pub resume_buffer: usize,
    /// How long a disconnected session can still be resumed.
    pub resume_timeout_secs: u64,
    /// Maximum `large_threshold` a client may request.
    pub max_large_threshold: u32,
    /// Seconds a connection may stay open without identifying.
    pub identify_timeout_secs: u64,
    /// A session may ask for a guild's whole member list (opcode 8, empty query) once
    /// per this many seconds; sooner requests get RATE_LIMITED.
    pub full_member_request_secs: u64,
    /// With DEBOUNCE_MESSAGE_REACTIONS, others' reactions on a message are held this
    /// long and sent together as MESSAGE_REACTION_ADD_MANY.
    pub reaction_debounce_ms: u64,
    /// Page origins allowed to open the QR login socket (`/remote-auth`). Empty means
    /// the origins of `api.public_url` and `gateway.public_url`.
    pub remote_auth_origins: Vec<String>,
    /// Largest message a client may send, in bytes. Discord's own limit is 4096; lazy
    /// member list subscriptions are the biggest real payloads and stay well under this.
    pub max_payload_bytes: usize,
    /// Messages a connection may send per minute (heartbeats included) before it is
    /// closed with 4008. Discord allows 120.
    pub messages_per_minute: u32,
    /// IDENTIFYs one user may send per minute, across all their connections.
    pub identifies_per_minute: u32,
    /// Live and resumable sessions one user may hold on one node; identifying past this
    /// closes their oldest session.
    pub max_sessions_per_user: usize,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:8081".into(),
            public_url: "ws://localhost:8081".into(),
            heartbeat_interval_ms: 41_250,
            resume_buffer: 1024,
            resume_timeout_secs: 180,
            max_large_threshold: 250,
            identify_timeout_secs: 30,
            full_member_request_secs: 30,
            reaction_debounce_ms: 1000,
            remote_auth_origins: vec![],
            max_payload_bytes: 64 * 1024,
            messages_per_minute: 120,
            identifies_per_minute: 12,
            max_sessions_per_user: 16,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CdnConfig {
    pub bind: String,
    pub public_url: String,
    /// "local" (files on disk under local_path) or "s3" (any S3-compatible store: AWS, MinIO, R2, B2...).
    pub storage: String,
    pub local_path: String,
    pub s3: S3Config,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct S3Config {
    /// Base URL of the S3 API, e.g. "https://s3.us-east-1.amazonaws.com" or "http://minio:9000".
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    /// true: endpoint/bucket/key (MinIO and most self-hosted stores). false: bucket.endpoint/key.
    pub path_style: bool,
    /// Prepended to every key, e.g. "dcb/".
    pub prefix: String,
}

impl Default for S3Config {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            bucket: String::new(),
            region: "us-east-1".into(),
            access_key: String::new(),
            secret_key: String::new(),
            path_style: true,
            prefix: String::new(),
        }
    }
}

impl Default for CdnConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:8082".into(),
            public_url: "http://localhost:8082".into(),
            storage: "local".into(),
            local_path: "./data/files".into(),
            s3: S3Config::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub url: String,
    pub max_connections: u32,
    /// Run migrations on start.
    pub migrate: bool,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: "postgres://dcb@localhost/dcb".into(),
            max_connections: 20,
            migrate: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BusConfig {
    /// "memory" for a single process, "postgres" to share events between processes.
    pub kind: String,
    /// Events a slow gateway session may fall behind by before it is disconnected.
    pub capacity: usize,
    /// LISTEN/NOTIFY channel for the postgres bus. Separate deployments sharing a
    /// database need different channels.
    pub channel: String,
}

impl Default for BusConfig {
    fn default() -> Self {
        Self { kind: "memory".into(), capacity: 65_536, channel: "dcb_events".into() }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SnowflakeConfig {
    /// Claim a free worker/process pair from the database at startup, so many
    /// processes can start from one config file. Ignores the two ids below.
    pub auto: bool,
    /// 0..=31, unique per machine.
    pub worker_id: u8,
    /// 0..=31, unique per process on a machine.
    pub process_id: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Secret used to sign tokens. Must be the same on every node.
    /// Empty means a random one per start (all tokens break on restart).
    pub token_secret: String,
    pub min_password_length: usize,
    /// WebAuthn relying party id: the domain security keys are bound to.
    /// Empty means the host of `api.public_url`.
    pub webauthn_rp_id: String,
    /// Extra page origins allowed to use security keys, besides https pages on the rp id's domain.
    pub webauthn_origins: Vec<String>,
    /// How long a self-deleted account can still be restored by logging in.
    pub account_deletion_days: u32,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            token_secret: String::new(),
            min_password_length: 8,
            webauthn_rp_id: String::new(),
            webauthn_origins: Vec::new(),
            account_deletion_days: 14,
        }
    }
}

impl Config {
    pub fn webauthn_rp_id(&self) -> String {
        if !self.security.webauthn_rp_id.is_empty() {
            return self.security.webauthn_rp_id.clone();
        }
        url::Url::parse(&self.api.public_url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| "localhost".into())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistrationConfig {
    /// "open", "invite" (needs a guild invite code) or "closed".
    pub mode: String,
    pub require_date_of_birth: bool,
    pub minimum_age: u32,
}

impl Default for RegistrationConfig {
    fn default() -> Self {
        Self { mode: "open".into(), require_date_of_birth: false, minimum_age: 13 }
    }
}

/// The admin panel at `/admin` on the api port.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    /// Serve the panel. It only lets in accounts marked as admins.
    pub enabled: bool,
    /// Usernames (or user ids) that are admins whatever the database says.
    /// The usual way to name the first admin; `dcb admin grant <user>` is the other.
    pub users: Vec<String>,
    /// How long a panel login lasts.
    pub session_hours: u32,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self { enabled: true, users: vec![], session_hours: 12 }
    }
}

/// Post-quantum end-to-end encrypted group DMs (MLS). See docs/e2ee.md.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct E2eeConfig {
    /// Serve /microcord/e2ee/ and accept encrypted group DMs.
    pub enabled: bool,
    /// MLS ciphersuites a new encrypted channel may use, by name or number.
    /// The first is what clients are told to prefer.
    pub ciphersuites: Vec<String>,
    /// Refuse any ciphersuite without a post-quantum key exchange.
    pub require_post_quantum: bool,
    pub max_devices_per_user: i64,
    /// Unclaimed key packages kept per device; uploads past this are refused.
    pub key_packages_per_device: i64,
    /// When a device has fewer unclaimed key packages than this, its sessions get
    /// MICROCORD_E2EE_KEY_PACKAGES_LOW.
    pub key_packages_low: i64,
    pub key_package_max_bytes: usize,
    /// Largest MLS message (commit, welcome, group info) accepted.
    pub handshake_max_bytes: usize,
    /// Largest encrypted message body accepted.
    pub ciphertext_max_bytes: usize,
    /// What an encrypted message's `content` reads as, for clients that can't decrypt.
    pub placeholder_text: String,
    /// Refuse plain messages in an encrypted channel.
    pub refuse_plaintext: bool,
    /// Refuse adding someone to an encrypted channel who has no encryption devices.
    pub require_devices_to_add: bool,
    /// Let clients send plain mention ids with an encrypted message so pings work.
    pub plaintext_mentions: bool,
    /// Days to keep commits and proposals; 0 keeps them as long as the channel.
    pub handshake_retention_days: u32,
    /// Hex-encoded 32-byte Ed25519 seed for the server's MLS external sender. Empty
    /// derives one from security.token_secret, so every node agrees. Changing either
    /// stops the server from removing people from existing groups.
    pub external_sender_seed: String,
    /// Key package claims per user per minute.
    pub claims_per_minute: u32,
    /// Commits per channel per 10 seconds.
    pub commits_per_10s: u32,
}

impl Default for E2eeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ciphersuites: vec!["MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519".into()],
            require_post_quantum: true,
            max_devices_per_user: 10,
            key_packages_per_device: 200,
            key_packages_low: 10,
            key_package_max_bytes: 8192,
            handshake_max_bytes: 1 << 20,
            ciphertext_max_bytes: 131_072,
            placeholder_text: "[Encrypted message]".into(),
            refuse_plaintext: true,
            require_devices_to_add: true,
            plaintext_mentions: true,
            handshake_retention_days: 0,
            external_sender_seed: String::new(),
            claims_per_minute: 60,
            commits_per_10s: 20,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    pub message_length: usize,
    pub guilds_per_user: i64,
    pub channels_per_guild: i64,
    pub roles_per_guild: i64,
    pub messages_fetch_max: i64,
    pub guild_name_max: usize,
    pub channel_name_max: usize,
    pub username_min: usize,
    pub username_max: usize,
    pub invite_max_age_secs: i64,
    /// Largest avatar, icon or banner accepted, in bytes.
    pub image_max_bytes: usize,
    /// Largest attachment accepted, in bytes.
    pub attachment_max_bytes: usize,
    /// Most attachments on one message.
    pub attachments_per_message: usize,
    /// Largest emoji image, in bytes.
    pub emoji_max_bytes: usize,
    /// Most static emojis per guild (and, separately, most animated ones).
    pub emojis_per_guild: i64,
    /// Most emojis an application can upload (Discord: 2000).
    pub emojis_per_application: i64,
    /// Largest sticker file, in bytes.
    pub sticker_max_bytes: usize,
    pub stickers_per_guild: i64,
    pub webhooks_per_channel: i64,
    /// Upcoming and running scheduled events per guild.
    pub scheduled_events_per_guild: usize,
    /// Soundboard sounds per guild (Discord: 8 without boosts, 96 at most).
    pub soundboard_sounds: usize,
    /// Audit log entries older than this are deleted.
    pub audit_log_retention_days: i64,
    /// Custom video call backgrounds a user can keep.
    pub video_backgrounds_per_user: i64,
    /// Notification settings snapshots a user can keep (Discord: 5).
    pub notification_snapshots_per_user: i64,
    /// Hours between data export (harvest) requests.
    pub harvest_cooldown_hours: i64,
    /// Most of a user's own messages put in a data export.
    pub harvest_max_messages: i64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            message_length: 2000,
            guilds_per_user: 100,
            channels_per_guild: 500,
            roles_per_guild: 250,
            messages_fetch_max: 100,
            guild_name_max: 100,
            channel_name_max: 100,
            username_min: 2,
            username_max: 32,
            invite_max_age_secs: 604_800,
            image_max_bytes: 10 * 1024 * 1024,
            attachment_max_bytes: 25 * 1024 * 1024,
            attachments_per_message: 10,
            emoji_max_bytes: 256 * 1024,
            emojis_per_guild: 50,
            emojis_per_application: 2000,
            sticker_max_bytes: 512 * 1024,
            stickers_per_guild: 60,
            soundboard_sounds: 48,
            webhooks_per_channel: 15,
            scheduled_events_per_guild: 100,
            audit_log_retention_days: 45,
            video_backgrounds_per_user: 25,
            notification_snapshots_per_user: 5,
            harvest_cooldown_hours: 24,
            harvest_max_messages: 100_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    /// "memory" counts per process. "postgres" shares buckets between every process on the database.
    pub store: String,
    /// Requests per second per user (or IP when not logged in).
    pub global_per_second: u32,
    /// Default bucket for any route.
    pub default_limit: u32,
    pub default_window_ms: u64,
    /// Bucket for sending messages, per channel.
    pub message_limit: u32,
    pub message_window_ms: u64,
    /// Requests per minute per address to the routes that check passwords or codes and
    /// create accounts (login, register, two-factor, handoff and QR login).
    pub auth_per_minute: u32,
    /// Login attempts per account per 10 minutes, whatever address they come from.
    pub login_per_account: u32,
    /// Reverse proxies (addresses or `address/prefix` networks) whose
    /// `X-Forwarded-For` header is believed. Requests from anywhere else are keyed on
    /// the connection's own address, so the header can't be used to dodge limits.
    pub trusted_proxies: Vec<String>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            store: "memory".into(),
            global_per_second: 50,
            default_limit: 50,
            default_window_ms: 1_000,
            message_limit: 5,
            message_window_ms: 5_000,
            auth_per_minute: 10,
            login_per_account: 10,
            trusted_proxies: vec![],
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FeaturesConfig {
    /// Report every user as having this premium type (0 none, 1 Classic, 2 Nitro, 3 Basic).
    pub premium_type: u8,
    /// Guild feature strings added to every guild (e.g. "COMMUNITY", "BANNER").
    pub guild_features: Vec<String>,
}

/// Developer applications, bots and interactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApplicationsConfig {
    /// Whether users may create applications at all.
    pub enabled: bool,
    pub max_per_user: i64,
    /// How long an application has to answer an interaction.
    pub interaction_timeout_ms: u64,
    /// Lets interactions_endpoint_url point at loopback or private addresses.
    /// Keep off on shared instances: the server posts to that address.
    pub allow_private_endpoints: bool,
    /// Check a new interactions_endpoint_url with a PING and a bad signature, like Discord.
    pub verify_endpoints: bool,
    /// How many days an OAuth2 refresh token works after it was issued. Each use
    /// replaces it with a new one, so an app that refreshes keeps its access.
    pub refresh_token_days: i64,
}

impl Default for ApplicationsConfig {
    fn default() -> Self {
        Self { enabled: true, max_per_user: 25, interaction_timeout_ms: 3000, allow_private_endpoints: false, verify_endpoints: true, refresh_token_days: 30 }
    }
}

/// Text messages for phone verification and SMS two-factor codes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SmsConfig {
    /// "log" (default) writes each text to the server log instead of sending it,
    /// which is fine for testing but means anyone who reads the log sees the codes.
    /// "twilio" sends through Twilio's Messages API or any service with the same API.
    /// "webhook" POSTs `{"to", "body"}` as JSON to `webhook_url`.
    /// "disabled" turns phone numbers and SMS two-factor off.
    pub provider: String,
    /// Sender number or messaging service id (Twilio `From`).
    pub from: String,
    pub twilio_account_sid: String,
    pub twilio_auth_token: String,
    /// Base URL of the Twilio-compatible API.
    pub twilio_base_url: String,
    pub webhook_url: String,
    /// Sent as `Authorization: Bearer ...` to the webhook when set.
    pub webhook_token: String,
    /// How long a code stays valid.
    pub code_ttl_secs: i64,
    /// Texts sent to one number per hour.
    pub max_per_number_per_hour: i64,
    /// Texts sent by the whole server per hour. Caps the bill if someone
    /// requests codes for many numbers (SMS pumping). 0 means no cap.
    pub max_per_hour: i64,
    /// Texts sent for one account per hour.
    pub max_per_user_per_hour: u32,
    /// Only text numbers starting with one of these, like ["+1", "+44"].
    /// Empty allows every country.
    pub allowed_prefixes: Vec<String>,
    /// Allow SMS as a two-factor method (needs a verified phone and TOTP or a security key).
    pub allow_mfa: bool,
}

impl Default for SmsConfig {
    fn default() -> Self {
        Self {
            provider: "log".into(),
            from: String::new(),
            twilio_account_sid: String::new(),
            twilio_auth_token: String::new(),
            twilio_base_url: "https://api.twilio.com".into(),
            webhook_url: String::new(),
            webhook_token: String::new(),
            code_ttl_secs: 600,
            max_per_number_per_hour: 5,
            max_per_hour: 500,
            max_per_user_per_hour: 10,
            allowed_prefixes: vec![],
            allow_mfa: true,
        }
    }
}

/// Tuning for AutoMod's built-in detectors.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AutomodConfig {
    /// SPAM rules: a member posting the same message this many times within
    /// `spam_window_secs` is spamming.
    pub spam_duplicates: usize,
    pub spam_window_secs: u64,
    /// Word lists for KEYWORD_PRESET rules: files with one keyword per line,
    /// using the same wildcards as keyword rules. A preset without a file
    /// matches nothing. Files are re-read when they change.
    pub preset_profanity: Option<String>,
    pub preset_sexual_content: Option<String>,
    pub preset_slurs: Option<String>,
    /// Mention raids: this many different members each sending a message with
    /// at least `raid_min_mentions` mentions within `raid_window_secs`.
    pub raid_authors: usize,
    pub raid_min_mentions: usize,
    pub raid_window_secs: u64,
    /// How long messages with mentions stay blocked after a raid is detected.
    pub raid_lockdown_secs: u64,
}

impl Default for AutomodConfig {
    fn default() -> Self {
        Self {
            spam_duplicates: 4,
            spam_window_secs: 30,
            preset_profanity: None,
            preset_sexual_content: None,
            preset_slurs: None,
            raid_authors: 5,
            raid_min_mentions: 3,
            raid_window_secs: 60,
            raid_lockdown_secs: 3600,
        }
    }
}

/// Link previews.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EmbedsConfig {
    /// Fetch URLs in messages and attach previews.
    pub enabled: bool,
    pub max_per_message: usize,
    pub timeout_ms: u64,
    /// Most bytes of a page read when looking for metadata.
    pub max_bytes: usize,
    pub max_redirects: usize,
    pub user_agent: String,
    /// Allow fetching loopback and private-network addresses. Keep off in production.
    pub allow_private_networks: bool,
    /// Hosts (and their subdomains) never fetched.
    pub blocked_hosts: Vec<String>,
    /// Optional outbound proxy URL. The proxy resolves names, so only IP literals are checked then.
    pub proxy: Option<String>,
    pub cache_secs: u64,
    pub cache_entries: usize,
    /// Serve preview images and video through the CDN's /external proxy so
    /// clients don't reveal their IP addresses to third-party sites.
    pub media_proxy: bool,
    pub media_proxy_max_bytes: usize,
}

impl Default for EmbedsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_per_message: 5,
            timeout_ms: 5000,
            max_bytes: 1024 * 1024,
            max_redirects: 5,
            user_agent: "Mozilla/5.0 (compatible; dcb-link-preview/0.1)".into(),
            allow_private_networks: false,
            blocked_hosts: vec![],
            proxy: None,
            cache_secs: 3600,
            cache_entries: 10_000,
            media_proxy: true,
            media_proxy_max_bytes: 25 * 1024 * 1024,
        }
    }
}

impl Config {
    /// Load from defaults, an optional TOML file, then `DCB__` env vars.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let mut fig = Figment::from(Serialized::defaults(Config::default()));
        if let Some(p) = path {
            if p.exists() {
                fig = fig.merge(Toml::file(p));
            } else {
                anyhow::bail!("config file {} not found", p.display());
            }
        }
        fig = fig.merge(Env::prefixed("DCB__").split("__"));
        let mut cfg: Config = fig.extract()?;
        cfg.validate()?;
        if cfg.security.token_secret.is_empty() {
            tracing::warn!("security.token_secret is empty; generating a random one, tokens will not survive a restart");
            use rand::Rng;
            let bytes: [u8; 32] = rand::thread_rng().gen();
            cfg.security.token_secret = bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.snowflake.worker_id > 31 || self.snowflake.process_id > 31 {
            anyhow::bail!("snowflake.worker_id and snowflake.process_id must be 0..=31");
        }
        for r in &self.roles {
            if !["api", "gateway", "cdn", "voice"].contains(&r.as_str()) {
                anyhow::bail!("unknown role {r:?}; use api, gateway, cdn or voice");
            }
        }
        if !["open", "invite", "closed"].contains(&self.registration.mode.as_str()) {
            anyhow::bail!("registration.mode must be open, invite or closed");
        }
        if self.admin.session_hours == 0 {
            anyhow::bail!("admin.session_hours must be at least 1");
        }
        if !self.api.versions.contains(&self.api.default_version) {
            anyhow::bail!("api.default_version must be one of api.versions");
        }
        if !self.security.token_secret.is_empty() && self.security.token_secret.len() < 32 {
            anyhow::bail!("security.token_secret must be at least 32 characters; it signs every token");
        }
        self.discovery.validate()?;
        self.app_widgets.validate()?;
        self.mail.validate()?;
        Ok(())
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
}

/// Message search.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchConfig {
    pub enabled: bool,
    /// Results past this count are not counted exactly; `total_results` stops here.
    pub max_counted: i64,
    /// Highest `offset` a client may page to (Discord allows 9975).
    pub max_offset: i64,
    /// Most channels searched in one guild query; larger guilds search the newest ones.
    pub max_channels: usize,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self { enabled: true, max_counted: 10_000, max_offset: 9975, max_channels: 2000 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VoiceConfig {
    pub enabled: bool,
    /// Where the voice WebSocket listens.
    pub bind: String,
    /// The `host:port` clients connect to for voice signalling, one per voice process.
    /// A channel always goes to `endpoints[channel_id % len]`, so list every voice
    /// process here, in the same order everywhere.
    pub endpoints: Vec<String>,
    /// This process's own entry in `endpoints` (it serves only the channels that map to it).
    /// Empty means "serve every channel", which is right for a single voice process.
    pub this_endpoint: String,
    /// UDP socket for audio and video packets.
    pub udp_bind: String,
    /// The address clients send UDP packets to (what the voice Ready reports).
    pub udp_public_ip: String,
    /// 0 means the port of udp_bind.
    pub udp_public_port: u16,
    pub token_ttl_secs: u64,
    pub heartbeat_interval_ms: u64,
    /// Most people who can watch one Go Live stream at once; 0 means no limit.
    pub max_stream_viewers: usize,
    /// Offer DAVE end-to-end encryption to clients that support it.
    pub dave: bool,
    /// How often the server sends each client RTCP receiver reports; 0 turns them off.
    pub rtcp_report_interval_ms: u64,
    /// The voice region id lobbies say they are hosted from (`region` on gateway lobby objects).
    pub lobby_region: String,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "0.0.0.0:8083".into(),
            endpoints: vec!["localhost:8083".into()],
            this_endpoint: String::new(),
            udp_bind: "0.0.0.0:50000".into(),
            udp_public_ip: "127.0.0.1".into(),
            udp_public_port: 0,
            token_ttl_secs: 300,
            heartbeat_interval_ms: 13_750,
            max_stream_viewers: 50,
            dave: true,
            rtcp_report_interval_ms: 5000,
            lobby_region: "us-east".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn defaults_are_valid() {
        super::Config::default().validate().unwrap();
    }

    fn key_paths(v: &toml::Value, prefix: &str, out: &mut Vec<String>) {
        if let toml::Value::Table(t) = v {
            for (k, v) in t {
                let path = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                if v.is_table() {
                    key_paths(v, &path, out);
                } else {
                    out.push(path);
                }
            }
        }
    }

    /// config.example.toml is the settings reference: it must parse, hold no key dcb
    /// would ignore, and list every setting there is.
    #[test]
    fn example_config_lists_every_setting() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml")).unwrap();
        let example: toml::Value = toml::from_str(&text).unwrap();
        let parsed: super::Config = toml::from_str(&text).unwrap();
        parsed.validate().unwrap();
        let roundtrip = toml::Value::try_from(&parsed).unwrap();
        let defaults = toml::Value::try_from(super::Config::default()).unwrap();
        let (mut in_example, mut known, mut all) = (vec![], vec![], vec![]);
        key_paths(&example, "", &mut in_example);
        key_paths(&roundtrip, "", &mut known);
        key_paths(&defaults, "", &mut all);
        let ignored: Vec<_> = in_example.iter().filter(|k| !known.contains(k)).collect();
        assert!(ignored.is_empty(), "config.example.toml has keys dcb ignores: {ignored:?}");
        // Long lists (discovery categories, widget layouts) are shown as commented examples.
        let commented = |k: &str| {
            let name = k.rsplit('.').next().unwrap_or(k);
            text.lines().any(|l| l.trim_start().starts_with('#') && (l.contains(&format!("{name} =")) || l.contains(&format!("[[{k}]]"))))
        };
        let missing: Vec<_> = all.iter().filter(|k| !in_example.contains(k) && !commented(k)).collect();
        assert!(missing.is_empty(), "config.example.toml doesn't list: {missing:?}");
    }
}
