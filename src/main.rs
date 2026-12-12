use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use dcb::config::Config;
use dcb::state::AppState;

#[derive(Parser)]
#[command(name = "dcb", version, about = "A scalable, configurable backend compatible with Discord clients")]
struct Args {
    /// Path to a TOML config file. Environment variables (DCB__SECTION__KEY) override it.
    #[arg(short, long, env = "DCB_CONFIG")]
    config: Option<PathBuf>,
    /// Only run these roles (comma separated: api,gateway,cdn), overriding the config.
    #[arg(long, value_delimiter = ',')]
    roles: Option<Vec<String>>,
    /// Print the effective config (secrets hidden) and exit.
    #[arg(long)]
    print_config: bool,
    /// Run database migrations and exit.
    #[arg(long)]
    migrate_only: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn")))
        .init();
    let args = Args::parse();
    let mut cfg = Config::load(args.config.as_deref())?;
    if let Some(r) = args.roles {
        cfg.roles = r;
        cfg.validate()?;
    }
    if args.print_config {
        let mut shown = cfg.clone();
        shown.security.token_secret = "<hidden>".into();
        println!("{}", toml::to_string_pretty(&shown)?);
        return Ok(());
    }

    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(cfg.database.max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&cfg.database.url)
        .await
        .with_context(|| "connecting to the database (database.url)")?;
    if cfg.database.migrate || args.migrate_only {
        sqlx::migrate!("./migrations").run(&db).await.context("running migrations")?;
        tracing::info!("database migrations are up to date");
    }
    if args.migrate_only {
        return Ok(());
    }

    let mut cfg = cfg;
    // Held for the life of the process so no other process takes the same ids.
    let _id_lock = if cfg.snowflake.auto {
        let (w, p, conn) = dcb::snowflake::claim_ids(&db).await.context("claiming snowflake ids")?;
        tracing::info!("snowflake ids: worker {w}, process {p}");
        cfg.snowflake.worker_id = w;
        cfg.snowflake.process_id = p;
        Some(conn)
    } else {
        None
    };
    let state = Arc::new(AppState::new(cfg.clone(), db)?);
    if state.cfg.sms.provider == "log" {
        tracing::warn!("sms.provider is \"log\": verification codes are written to this log instead of being texted");
    }
    let mut tasks = tokio::task::JoinSet::new();

    // Housekeeping: drop idle rate limit buckets and abandoned uploads.
    {
        let state = state.clone();
        tasks.spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(60));
            let mut ticks = 0u64;
            loop {
                t.tick().await;
                state.ratelimit.sweep(Duration::from_secs(600)).await;
                ticks += 1;
                match dcb::api::threads::auto_archive(&state).await {
                    Ok(n) if n > 0 => tracing::debug!("archived {n} idle threads"),
                    Err(e) => tracing::warn!("archiving idle threads failed: {e}"),
                    _ => {}
                }
                if let Err(e) = dcb::api::polls::finish_due(&state).await {
                    tracing::warn!("closing finished polls failed: {e:?}");
                }
                if let Err(e) = dcb::api::events::finish_due(&state).await {
                    tracing::warn!("ending scheduled events failed: {e}");
                }
                match dcb::api::mfa::purge_deleted(&state).await {
                    Ok(n) if n > 0 => tracing::info!("erased {n} deleted accounts"),
                    Err(e) => tracing::warn!("erasing deleted accounts failed: {e:?}"),
                    _ => {}
                }
                if let Err(e) = dcb::api::interactions::sweep(&state).await {
                    tracing::warn!("sweeping old interactions failed: {e:?}");
                }
                if let Err(e) = dcb::api::mfa::sweep(&state).await {
                    tracing::warn!("sweeping two-factor tickets failed: {e}");
                }
                if let Err(e) = dcb::sms::sweep(&state).await {
                    tracing::warn!("sweeping text message codes failed: {e}");
                }
                if ticks % 10 == 0 {
                    match state.storage.sweep("pending", Duration::from_secs(2 * 3600)).await {
                        Ok(n) if n > 0 => tracing::info!("removed {n} abandoned uploads"),
                        Err(e) => tracing::warn!("sweeping uploads failed: {e}"),
                        _ => {}
                    }
                    if let Err(e) = dcb::api::audit::prune(&state.db, state.cfg.limits.audit_log_retention_days).await {
                        tracing::warn!("pruning the audit log failed: {e}");
                    }
                }
            }
        });
    }

    // Lobbies left empty past their idle timeout shut down.
    {
        let state = state.clone();
        tasks.spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(5));
            loop {
                t.tick().await;
                if let Err(e) = dcb::api::lobbies::shut_down_idle(&state).await {
                    tracing::warn!("shutting down idle lobbies failed: {e:?}");
                }
            }
        });
    }

    // With api.single_port, the API's listener also serves the gateway, the CDN and
    // the voice WebSocket, so one TLS tunnel or proxy in front of it is enough.
    let single = cfg.api.single_port && cfg.has_role("api");
    let mut gateway_app = None;
    let mut cdn_app = None;
    let mut voice_app = None;
    if cfg.has_role("gateway") {
        let app = dcb::gateway::router(state.clone());
        if single {
            gateway_app = Some(app);
        } else {
            let listener =
                tokio::net::TcpListener::bind(&cfg.gateway.bind).await.with_context(|| format!("binding gateway to {}", cfg.gateway.bind))?;
            tracing::info!("gateway listening on {} (public {})", cfg.gateway.bind, cfg.gateway.public_url);
            tasks.spawn(async move {
                axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
            });
        }
    }
    if cfg.has_role("cdn") {
        let app = dcb::cdn::router(state.clone());
        if single {
            cdn_app = Some(app);
        } else {
            let listener = tokio::net::TcpListener::bind(&cfg.cdn.bind).await.with_context(|| format!("binding cdn to {}", cfg.cdn.bind))?;
            tracing::info!("cdn listening on {} (public {})", cfg.cdn.bind, cfg.cdn.public_url);
            tasks.spawn(async move {
                axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
            });
        }
    }
    if cfg.has_role("voice") && cfg.voice.enabled {
        let (app, _server) = dcb::voice::start(state.clone()).await?;
        if single {
            tracing::info!("voice udp on {}, public {}:{}", cfg.voice.udp_bind, _server.public_ip, _server.public_port);
            voice_app = Some(app);
        } else {
            let listener = tokio::net::TcpListener::bind(&cfg.voice.bind).await.with_context(|| format!("binding voice to {}", cfg.voice.bind))?;
            tracing::info!("voice listening on {} (udp {}, public {}:{})", cfg.voice.bind, cfg.voice.udp_bind, _server.public_ip, _server.public_port);
            tasks.spawn(async move {
                axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
            });
        }
    }
    if cfg.has_role("api") {
        let api = dcb::api::router(state.clone());
        let app = if single { dcb::single_port::router(api, gateway_app, cdn_app, voice_app) } else { api };
        let listener = tokio::net::TcpListener::bind(&cfg.api.bind).await.with_context(|| format!("binding api to {}", cfg.api.bind))?;
        tracing::info!("api listening on {} (public {}){}", cfg.api.bind, cfg.api.public_url, if single { ", serving every role on this port" } else { "" });
        tasks.spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
        });
    }

    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
        r = tasks.join_next() => if let Some(Err(e)) = r { anyhow::bail!("a server task failed: {e}") },
    }
    Ok(())
}
