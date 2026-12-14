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
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Manage admin panel access and instance settings from the shell.
    Admin {
        #[command(subcommand)]
        action: AdminCmd,
    },
}

#[derive(clap::Subcommand)]
enum AdminCmd {
    /// Make an account an admin (by username, email or user id).
    Grant { user: String },
    /// Take admin rights away from an account.
    Revoke { user: String },
    /// List admin accounts.
    List,
    /// Set who can register: open, invite or closed. "config" goes back to the config file.
    Registration { mode: String },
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
    if let Some(Command::Admin { action }) = args.command {
        return admin_command(&cfg, &db, action).await;
    }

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
    // Voice states belong to gateway sessions, and a lone node starts with none, so
    // anything left from before a restart is someone who is no longer connected (the
    // web client would show them "in voice" forever). A shared bus means other nodes
    // may still hold live sessions, so their states are left alone.
    if !state.bus.shared() {
        if let Err(e) = dcb::api::voice::clear_after_restart(&state).await {
            tracing::warn!("clearing voice states left from before the restart failed: {e:?}");
        }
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
                if let Err(e) = dcb::api::oauth2::sweep(&state).await {
                    tracing::warn!("sweeping expired app grants failed: {e}");
                }
                if let Err(e) = dcb::api::mfa::sweep(&state).await {
                    tracing::warn!("sweeping two-factor tickets failed: {e}");
                }
                if let Err(e) = dcb::sms::sweep(&state).await {
                    tracing::warn!("sweeping text message codes failed: {e}");
                }
                if ticks.is_multiple_of(10) {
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
    // Every listener also answers /healthz, /readyz and /metrics.
    let single = cfg.api.single_port && cfg.has_role("api");
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut servers = tokio::task::JoinSet::new();
    let mut serve = |name: &'static str, listener: tokio::net::TcpListener, app: axum::Router| {
        let app = dcb::health::router(state.clone()).merge(app);
        let mut stop = stop_rx.clone();
        servers.spawn(async move {
            let r = axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                .with_graceful_shutdown(async move {
                    let _ = stop.wait_for(|s| *s).await;
                })
                .await;
            (name, r)
        });
    };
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
            serve("gateway", listener, app);
        }
    }
    if cfg.has_role("cdn") {
        let app = dcb::cdn::router(state.clone());
        if single {
            cdn_app = Some(app);
        } else {
            let listener = tokio::net::TcpListener::bind(&cfg.cdn.bind).await.with_context(|| format!("binding cdn to {}", cfg.cdn.bind))?;
            tracing::info!("cdn listening on {} (public {})", cfg.cdn.bind, cfg.cdn.public_url);
            serve("cdn", listener, app);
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
            serve("voice", listener, app);
        }
    }
    if cfg.has_role("api") {
        let api = dcb::api::router(state.clone());
        let app = if single { dcb::single_port::router(api, gateway_app, cdn_app, voice_app) } else { api };
        let listener = tokio::net::TcpListener::bind(&cfg.api.bind).await.with_context(|| format!("binding api to {}", cfg.api.bind))?;
        if cfg.api.stub_unknown_routes {
            tracing::warn!("api.stub_unknown_routes is ignored: unknown routes answer 404 like Discord");
        }
        tracing::info!("api listening on {} (public {}){}", cfg.api.bind, cfg.api.public_url, if single { ", serving every role on this port" } else { "" });
        serve("api", listener, app);
    }

    tokio::select! {
        sig = shutdown_signal() => tracing::info!("{sig} received, shutting down"),
        r = tasks.join_next() => anyhow::bail!("a background task stopped: {r:?}"),
        r = servers.join_next(), if !servers.is_empty() => match r {
            Some(Ok((name, Err(e)))) => anyhow::bail!("the {name} server stopped: {e}"),
            r => anyhow::bail!("a server stopped: {r:?}"),
        },
    }

    // Stop taking new work, tell gateway clients to reconnect (they resume elsewhere
    // or here after the restart), then give open requests a moment to finish.
    let told = state.gateway.drain().await;
    tracing::info!("told {told} gateway sessions to reconnect");
    let _ = stop_tx.send(true);
    let grace = Duration::from_secs(cfg.api.shutdown_grace_secs);
    let started = std::time::Instant::now();
    let finished = tokio::time::timeout(grace, async {
        while servers.join_next().await.is_some() {}
        // Upgraded sockets aren't tracked by the servers: wait for their close frames.
        while state.gateway.connections.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    match finished {
        Ok(()) => tracing::info!("stopped cleanly in {:.1}s", started.elapsed().as_secs_f64()),
        Err(_) => tracing::warn!(
            "{} gateway sockets and open requests didn't finish within {}s; exiting anyway",
            state.gateway.connections.load(std::sync::atomic::Ordering::Relaxed),
            grace.as_secs()
        ),
    }
    tasks.abort_all();
    Ok(())
}

/// Waits for Ctrl-C, or SIGTERM where there is one (what Docker and systemd send).
async fn shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return "Ctrl-C";
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "Ctrl-C",
            _ = term.recv() => "SIGTERM",
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "Ctrl-C"
    }
}

/// `dcb admin ...`: works on the database directly, so it runs without the server.
async fn admin_command(cfg: &Config, db: &sqlx::PgPool, action: AdminCmd) -> anyhow::Result<()> {
    async fn find(db: &sqlx::PgPool, who: &str) -> anyhow::Result<(i64, String)> {
        let id = who.parse::<i64>().ok();
        let row: Option<(i64, String)> = sqlx::query_as(
            "SELECT id, username FROM users WHERE NOT deleted AND NOT bot AND (id = $2 OR lower(email) = lower($1) OR (lower(username) = lower($1) AND discriminator = 0)) LIMIT 1",
        )
        .bind(who)
        .bind(id)
        .fetch_optional(db)
        .await?;
        row.with_context(|| format!("no account found for {who:?}"))
    }
    async fn audit(db: &sqlx::PgPool, action: &str, target: Option<i64>, detail: serde_json::Value) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO admin_audit_log (admin_id, action, target_type, target_id, detail, ip) VALUES (NULL, $1, $2, $3, $4, 'cli')")
            .bind(action)
            .bind(if target.is_some() { "user" } else { "instance" })
            .bind(target)
            .bind(detail)
            .execute(db)
            .await?;
        Ok(())
    }
    match action {
        AdminCmd::Grant { user } => {
            let (id, name) = find(db, &user).await?;
            sqlx::query("UPDATE users SET admin = true WHERE id = $1").bind(id).execute(db).await?;
            audit(db, "user.grant-admin", Some(id), serde_json::json!({"username": name})).await?;
            println!("{name} ({id}) is now an admin. Log in at {}/admin", cfg.api.public_url.trim_end_matches('/'));
        }
        AdminCmd::Revoke { user } => {
            let (id, name) = find(db, &user).await?;
            sqlx::query("UPDATE users SET admin = false WHERE id = $1").bind(id).execute(db).await?;
            sqlx::query("DELETE FROM admin_sessions WHERE user_id = $1").bind(id).execute(db).await?;
            audit(db, "user.revoke-admin", Some(id), serde_json::json!({"username": name})).await?;
            println!("{name} ({id}) is no longer an admin.");
            if !cfg.admin.users.is_empty() {
                println!("Note: accounts named in admin.users in the config stay admins.");
            }
        }
        AdminCmd::List => {
            let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, username FROM users WHERE admin AND NOT deleted ORDER BY id").fetch_all(db).await?;
            for (id, name) in &rows {
                println!("{id}\t{name}");
            }
            for name in &cfg.admin.users {
                println!("(config)\t{name}");
            }
            if rows.is_empty() && cfg.admin.users.is_empty() {
                println!("No admins yet. Run: dcb admin grant <username>");
            }
        }
        AdminCmd::Registration { mode } => {
            let mode = mode.to_lowercase();
            let set = match mode.as_str() {
                "config" | "default" | "reset" => None,
                m if dcb::api::admin::MODES.contains(&m) => Some(m),
                _ => anyhow::bail!("registration must be open, invite, closed or config"),
            };
            dcb::api::admin::store_registration_mode(cfg, db, set, None).await?;
            audit(db, "registration.set", None, serde_json::json!({"to": set.unwrap_or(&cfg.registration.mode), "from_panel": set.is_some()})).await?;
            match set {
                Some(m) => println!("Registration is now {m}. Running servers pick this up at once."),
                None => println!("Registration follows the config file again ({}).", cfg.registration.mode),
            }
        }
    }
    Ok(())
}
