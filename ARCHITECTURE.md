# How dcb is built

dcb is one Rust binary (axum and tokio on Postgres) that can play four roles: the REST
API, the WebSocket gateway, the CDN and the voice server. `roles` in the config picks
which ones a process runs, so a small instance runs everything in one process and a big
one runs many processes with one role each.

For settings, see [`config.example.toml`](config.example.toml): it lists every setting
with a comment, and a test fails when a new setting isn't listed there. For running an
instance safely, see [`SECURITY.md`](SECURITY.md).

## The parts

```
client ──HTTP──▶ api (src/api)  ──writes──▶ Postgres
   ▲                  │
   │                  └─publish──▶ bus (src/bus.rs) ──▶ gateway sessions (src/gateway) ──WebSocket──▶ client
   │
   ├──HTTP──▶ cdn (src/cdn.rs) ──▶ storage (local disk or S3)
   └──WS/UDP─▶ voice (src/voice) ──relays media between participants
```

- **State** (`src/state.rs`): what every handler gets. It holds the config, the database
  pool, the event bus, the id generator, the message store, the rate limiter, the
  gateway hub, file storage, the link unfurler and the mailer.
- **API** (`src/api/`): one file per area of Discord's API. `src/api/mod.rs` builds the
  router (every route is served under `/api` and `/api/v{N}`), authenticates requests,
  applies rate limits, and turns errors into Discord's JSON error shape.
- **Bus** (`src/bus.rs`): the API publishes events (`MESSAGE_CREATE` and so on) with a
  target: some users, or a guild (optionally only members who can see one channel).
  `memory` keeps it in one process; `postgres` shares it between processes with
  LISTEN/NOTIFY.
- **Gateway** (`src/gateway/`): each connection is a session. It identifies, gets READY
  (`ready.rs`), and then receives the bus events meant for its user, checked against
  that user's permissions. `cluster.rs` keeps presences in sync between gateway
  processes; `memberlist.rs` serves the lazy member list.
- **Voice** (`src/voice/`): Discord's voice WebSocket and a UDP relay. Media is decrypted
  with the sender's key and encrypted again for each listener; it is never mixed.
  `webrtc.rs` serves browsers, `dave.rs` runs the end-to-end encryption handshake.
- **CDN** (`src/cdn.rs`, `src/storage.rs`, `src/s3.rs`): serves avatars, icons and
  attachments at Discord's CDN paths and takes direct uploads.
- **Data** (`src/db.rs`, `src/models.rs`, `src/store.rs`, `src/views.rs`): `db.rs` has
  shared queries and the permission context, `models.rs` the rows and their JSON shapes,
  `store.rs` message storage behind a trait, `views.rs` objects built from several
  tables that both the API and the gateway send.
- **Outside services**: `mail.rs` (SMTP, or the log when none is set), `sms.rs` (log,
  Twilio-compatible API or a webhook), `unfurl.rs` (link previews, with SSRF checks).

## Conventions for API code

These keep handlers short and alike. Use the shared helper instead of writing the check
again.

- **Who is calling**: take `Auth(me)` as an extractor. It rejects requests without a
  valid token. Bots and OAuth2 tokens are users too; `OAuthScopes` and `OAuthApp` tell
  them apart where it matters.
- **Access**: `guilds::guild_access(state, guild_id, me)` returns the guild and the
  caller's `PermContext`, or "Unknown Guild" when the caller isn't a member.
  `channels::channel_access(state, channel_id, me)` returns an `Access` with the
  channel's computed permissions; call `.require(permission)` on it. Treat "can't see
  it" as "doesn't exist", as Discord does, so ids can't be probed.
- **Errors**: return `ApiResult<T>`. `ApiError` has constructors for Discord's codes
  (`ApiError::unknown_user()`, `ApiError::field(...)` for form errors,
  `ApiError::coded(status, code, message)` for the rest).
- **Ids**: path and query ids go through `parse_id(field, s)`; ids in a JSON body through
  `json_id(field, &body[field])` (or `json_id_required`). Both answer junk with
  Discord's form error.
- **Rate limits**: every route already has a per-route, per-user bucket and the global
  limit (in `api/mod.rs`); routes in `AUTH_ROUTES` also have a per-IP limit. For an
  extra limit on something costly (mail, SMS, prune, uploads), call
  `state.ratelimit.enforce(bucket, key, limit, window).await?`.
- **Two-factor**: actions that change sign-in details, delete or hand over something
  important call `mfa::require_mfa` (or `require_mfa_or_password`) before they change
  anything.
- **Events**: after a change is committed, send it with `state.dispatch_guild`,
  `state.dispatch_user` or `state.dispatch(target, name, data)`.
- **Secrets**: compare tokens and codes with `crate::auth::ct_eq`, never `==`. Store
  codes hashed, count wrong guesses in the same `UPDATE` that checks them, and make
  "use once" an `UPDATE ... WHERE NOT used` that checks the rows it changed.
- **Lists**: clamp a client's `limit` to Discord's maximum, and page with
  `before`/`after` ids rather than offsets where Discord does.
- **Routes dcb doesn't run**: `unsupported.rs` answers them with a clear refusal or an
  empty list, so the official clients show a message instead of breaking.

## Database

The schema is in `migrations/`, applied in order at start when `database.migrate` is on
(or with `--migrate-only`). Never edit a migration that
has shipped; add a new file. Queries are plain runtime `sqlx::query` calls, so the crate
builds without a database.

## Tests

- `cargo test --lib`: unit tests (crypto, ETF, permission math, config, ...).
- `tests/e2e.rs`: starts a real server against `DCB_TEST_DATABASE_URL` and talks to it as
  a client over HTTP, WebSocket and UDP. Every security fix gets a test here.
- `cargo clippy --all-targets -- -D warnings` should pass.

The test database is kept between runs, so a test must not assume it starts empty; look
for what the test itself made.
