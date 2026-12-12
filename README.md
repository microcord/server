# dcb

A self-hosted backend that speaks Discord's client API: REST under `/api/v6`–`/api/v10`,
the WebSocket gateway, and a small CDN. Written in Rust (axum, tokio, sqlx) on Postgres.
The API reference used throughout is Discord Userdoccers.

**Status: stages 1 to 5 built; video and screen share are signalled and relayed but untested.** Accounts, guilds, channels, roles and
permissions, members, bans, invites, messages, replies, mentions, pins, typing, read
states, DMs and group DMs, friends and blocks, presence, the lazy member list, RESUME, and
JSON/ETF with zlib-stream or zstd-stream compression. From stage 2: avatars, banners,
guild and group DM icons, attachments (both the upload-slot flow and multipart), custom
emojis, stickers, reactions, per-guild member avatars and link previews (with a guard
against fetching private addresses). From stage 3: incoming webhooks (create, execute by
token with files, edit and delete their messages), the audit log with reasons, threads
(public, private and announcement, with members, archiving, locking and auto-archive) and
forum channels (posts with tags, the post search the client's forum view uses), message search with Discord's filters, and scheduled events with "interested" users.
From stage 4: several processes can share one database (see below). From stage 5: voice
channels and stages (see Voice below).

## Run it

You need Rust (stable) and Postgres 14 or newer.

```sh
createdb dcb
cp config.example.toml dcb.toml        # then set security.token_secret
cargo run --release -- --config dcb.toml
```

Migrations run at startup. By default the API listens on :8080, the gateway on :8081 and
the CDN on :8082.

Useful flags:

- `--roles api,gateway` runs only some parts in this process.
- `--print-config` shows the effective configuration (the secret is hidden).
- `--migrate-only` applies migrations and exits.

Set `RUST_LOG=dcb=debug` for more logging. Routes that clients call but dcb doesn't
implement yet are logged under `dcb::compat`, which is the quickest way to find gaps.

## Configure it

Every setting is in [`config.example.toml`](config.example.toml), with comments. Any key can
be overridden by an environment variable: `DCB__SECTION__KEY`, for example
`DCB__REGISTRATION__MODE=invite`.

When you run more than one process, give each a unique `snowflake.worker_id` /
`snowflake.process_id` pair. Spreading the gateway over several nodes also needs a shared
event bus, which is planned but not built; today `bus.kind = "memory"` means one process.

## Point a client at it

A client finds its servers through four values in its environment: `API_ENDPOINT`
(`//your-host:8080/api`), `GATEWAY_ENDPOINT` (`ws://your-host:8081`), `CDN_HOST` and
`MEDIA_PROXY_ENDPOINT` (`your-host:8082`). How you change them depends on the client you
use; dcb does not ship or patch any client.

Bot libraries work by changing their base URLs. `scripts/discordpy_probe.py` does this for
discord.py: it logs in, receives the guild, sends a message and a file, reacts, gets a
message and replies.

## Run several processes

Set `bus.kind = "postgres"` and `snowflake.auto = true`, then start as many processes
as you like against the same database, each with the roles it should serve
(`roles = ["gateway"]`, `roles = ["api"]`, ...), behind any load balancer. Events and
presences travel between them through Postgres; no Redis or NATS needed.

Set `rate_limits.store = "postgres"` too, so every process counts requests in the same
buckets. A client that reconnects to a different gateway process can RESUME: that
process asks the others over the bus, and the one holding the session hands over the
events the client missed (a few events published during the handover may arrive twice;
Discord clients ignore duplicates by id). An unknown session id takes up to 2 seconds
to be refused, while the other processes are asked.

## Voice

The `voice` role runs Discord's voice server: the voice WebSocket (versions 4 to 8) on
`voice.bind` and a UDP relay on `voice.udp_bind`. Gateway opcode 4 joins, moves and
leaves channels; the client then gets `VOICE_SERVER_UPDATE` with a signed token and the
endpoint from `voice.endpoints`. Media is relayed, never mixed: each packet is decrypted
with the sender's key and encrypted again for each listener (modes
`aead_aes256_gcm_rtpsize` and `aead_xchacha20_poly1305_rtpsize`). Moving, muting and
disconnecting members, stage suppress and request to speak work through the usual REST
routes.

To run several voice processes, list every one in `voice.endpoints` and give each its
own `voice.this_endpoint`; a channel always lands on the same one. Set
`voice.udp_public_ip` to the address clients can reach. Clients connect with
`wss://<endpoint>`, so put TLS in front of the voice WebSocket (any reverse proxy).

Not yet: end-to-end encryption (DAVE is not offered; discord.py accepts that, the official
client is untested), voice in DMs and group DMs, Go Live streams, and RTCP passthrough. `scripts/compat/dpy_voice.py`
checks that two discord.py clients can join a channel and hear each other.

## Tests

```sh
cargo test --lib                        # unit tests, no database needed
createdb dcb_test
cargo test --test e2e                   # real HTTP + WebSocket against Postgres
```

The end-to-end tests use `DCB_TEST_DATABASE_URL`
(default `postgres://dcb@127.0.0.1/dcb_test`) and skip themselves if it can't be reached.

## Layout

- `src/api/`: REST routes (`auth`, `users`, `guilds`, `channels`, `invites`, `misc`)
- `src/gateway/`: sessions, READY, ETF, compression, presence, member list
- `src/permissions.rs`: Discord's permission math, with overwrites and timeouts
- `src/bus.rs`: event fan-out between the REST side and gateway sessions
- `src/cdn.rs`: serves stored files at Discord CDN paths, takes direct uploads
- `src/voice/`: voice WebSocket, transport encryption, UDP relay; `src/api/voice.rs`: voice states
- `src/storage.rs`: where files live (local disk), image checks; `src/s3.rs`: S3-compatible storage
- `migrations/`: the Postgres schema

## Roadmap

1. Text MVP (this)
2. Avatars, icons, attachments, reactions, custom emojis, stickers, member avatars, link previews (done)
3. Threads, forums, webhooks, audit log, search, scheduled events (done)
4. Shared event bus and horizontal scaling: Postgres bus, shared rate limits and cross-node RESUME done
5. Voice and stages (done); video, Go Live, DAVE and DM calls next
