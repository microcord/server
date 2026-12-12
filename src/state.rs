//! Shared application state.

use std::sync::Arc;

use sqlx::PgPool;

use crate::bus::{Event, EventBus, Target};
use crate::config::Config;
use crate::ratelimit::RateLimiter;
use crate::snowflake::SnowflakeGen;
use crate::store::MessageStore;

pub struct AppState {
    pub cfg: Arc<Config>,
    pub db: PgPool,
    pub bus: Arc<dyn EventBus>,
    pub ids: SnowflakeGen,
    pub messages: Arc<dyn MessageStore>,
    pub ratelimit: RateLimiter,
    pub gateway: Arc<crate::gateway::Hub>,
    pub storage: Arc<dyn crate::storage::Storage>,
    pub unfurler: Option<Arc<crate::unfurl::Unfurler>>,
    /// Proxies whose `X-Forwarded-For` is believed (`rate_limits.trusted_proxies`).
    pub trusted_proxies: Vec<crate::client_ip::Net>,
    pub mail: Arc<crate::mail::Mailer>,
}

pub type State = Arc<AppState>;

impl AppState {
    pub fn new(cfg: Config, db: PgPool) -> anyhow::Result<Self> {
        let bus = crate::bus::from_config(&cfg.bus, &db)?;
        let ids = SnowflakeGen::new(cfg.snowflake.worker_id, cfg.snowflake.process_id);
        let messages: Arc<dyn MessageStore> = Arc::new(crate::store::PgMessageStore::new(db.clone()));
        let storage = crate::storage::from_config(&cfg.cdn)?;
        let ratelimit = RateLimiter::from_config(&cfg.rate_limits.store, &db)?;
        let unfurler = if cfg.embeds.enabled { Some(Arc::new(crate::unfurl::Unfurler::new(&cfg.embeds, &cfg.cdn.public_url, &cfg.security.token_secret)?)) } else { None };
        let trusted_proxies = crate::client_ip::parse_trusted(&cfg.rate_limits.trusted_proxies);
        let mail = Arc::new(crate::mail::Mailer::from_config(&cfg.mail)?);
        Ok(Self { cfg: Arc::new(cfg), db, bus, ids, messages, ratelimit, gateway: Arc::new(crate::gateway::Hub::new()), storage, unfurler, trusted_proxies, mail })
    }

    /// The address a request came from, for rate limits and session records.
    pub fn client_ip(&self, headers: &axum::http::HeaderMap, ext: &axum::http::Extensions) -> String {
        crate::client_ip::key(headers, ext, &self.trusted_proxies)
    }

    pub fn next_id(&self) -> i64 {
        self.ids.next()
    }

    pub fn dispatch(&self, target: Target, name: &str, data: serde_json::Value) {
        self.bus.publish(Event::new(target, name, data));
    }

    pub fn dispatch_guild(&self, guild_id: i64, name: &str, data: serde_json::Value) {
        self.dispatch(Target::Guild { guild_id, channel_id: None }, name, data);
    }

    pub fn dispatch_user(&self, user_id: i64, name: &str, data: serde_json::Value) {
        self.dispatch(Target::User(user_id), name, data);
    }
}
