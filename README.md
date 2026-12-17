# dcb

A self-hosted backend that speaks Discord's client API: REST under `/api/v6`–`/api/v10`,
the WebSocket gateway, and a small CDN. Written in Rust (axum, tokio, sqlx) on Postgres.
The API reference used throughout is Discord Userdoccers.

**Status: stages 1 to 5 built, plus a compatibility pass and DAVE end-to-end voice
encryption. Not yet tried with the official Discord app.**

What works, roughly in the order it was built:

- **Text:** accounts, guilds, channels, roles and permissions, members, bans, invites,
  messages, replies, mentions, pins, typing, read states, DMs and group DMs, friends and
  blocks, notes on users, presence, the lazy member list, RESUME, JSON/ETF with
  zlib-stream or zstd-stream compression.
- **Accounts:** two-factor login with an authenticator app, security keys (WebAuthn, ES256)
  and backup codes, the two-factor prompt before sensitive changes (`60003` and
  `/mfa/finish`), and disabling or deleting your own account (restored by logging in again
  until `security.account_deletion_days` runs out, then erased). SMS codes work once a
  text provider is set (`[sms]`). Viewing backup codes also asks for a mailed key when
  `[mail]` has an SMTP server.
- **Mail:** email verification, password reset, one-time login links, email change codes,
  report verification codes and data package links. Set `mail.smtp_url` to send them;
  without it each message is written to the server log.
- **Files:** avatars, banners, guild and group DM icons, attachments (upload slots and
  multipart), custom emojis, stickers, reactions (normal and burst), member avatars, link
  previews (with a guard against fetching private addresses).
- **Community:** webhooks (including ones that start forum posts with `thread_name` and
  `applied_tags`), announcement channels that other servers follow and publish into,
  threads and forums, the audit log, message search (the old query form and the newer
  tabbed form), member search for moderators, scheduled events (including recurring ones
  with per-occurrence exceptions), polls, AutoMod (keyword, regex, word-list, spam,
  mention and mention-raid rules that block, alert or time out, and name rules that
  quarantine members; word lists come from files you configure), server templates, welcome screen,
  onboarding, widget, saved messages, notification settings.
- **Voice:** voice channels, stages and stage instances, the soundboard, calls in DMs and
  group DMs (ringing, `CALL_CREATE`/`CALL_UPDATE`), Go Live streams, and DAVE end-to-end
  encryption.

[`COVERAGE.md`](COVERAGE.md) lists which documented routes answer and which don't.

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

## Run it with Docker

No Rust needed. Every push to `main` publishes an image for linux/amd64 and linux/arm64 to
`ghcr.io/microcord/server` (tags `latest`, `main`, `sha-<commit>`, and `1.2.3` / `1.2` for
release tags).

```sh
cp .env.example .env     # set POSTGRES_PASSWORD and DCB__SECURITY__TOKEN_SECRET (openssl rand -hex 32)
docker compose up -d     # Postgres + dcb; migrations run at startup
docker compose logs -f dcb
```

This starts the API on :8080, the gateway on :8081, the CDN on :8082, the voice WebSocket
on :8083 and voice audio on UDP :50000. Uploaded files live in the `dcb-data` volume, the
database in `db-data`. Settings come from [`docker/dcb.toml`](docker/dcb.toml), which is
mounted into the container (edit it, then `docker compose restart dcb`), and every
`DCB__SECTION__KEY` line in `.env` overrides it. Set `DCB__VOICE__UDP_PUBLIC_IP` to the
address clients reach this host at, or voice won't carry audio.

To build the image from this checkout instead of pulling it: `docker compose up -d --build`.
To build it by hand: `docker build -t dcb .` (or `docker buildx build --platform
linux/amd64,linux/arm64 ...`; the Dockerfile cross-compiles, so no emulation is needed).
`docker buildx build --target binary --output dist .` writes just the `dcb` executable.

The image runs as a non-root user (uid 65532) on a distroless base with no shell. It
reads its config from `DCB_CONFIG` (`/etc/dcb/dcb.toml`) and takes the usual flags, for
example `docker compose run --rm dcb --print-config`.

### Manage it with manage.sh

`./manage.sh` wraps the everyday Docker chores in one command. Run it from the checkout
(it works from its own directory). When `.env` sets `DCB_DOMAIN`, it includes the Caddy
HTTPS service (`--profile tls`) by itself; `--tls` and `--no-tls` override that.

```sh
./manage.sh start                 # start everything and wait until dcb answers /readyz
./manage.sh stop                  # stop the containers (nothing is removed)
./manage.sh restart               # recreate dcb so .env and docker/dcb.toml changes apply
./manage.sh restart all           # ... or every service; or name them: restart caddy
./manage.sh status                # containers, whether dcb answers, HTTPS, newest backup
./manage.sh logs                  # follow dcb's logs; logs db, logs caddy, logs all
./manage.sh rebuild               # build the image from this checkout and restart (--no-cache)
./manage.sh update                # git pull, back up, rebuild, restart (./update.sh does this)
./manage.sh pull                  # run the published image instead of building one
./manage.sh backup                # database dump to backups/, keeps the newest 7
./manage.sh backups               # list them
./manage.sh restore backups/dcb-2026-12-14-120000.sql.gz   # asks first, backs up the current one
./manage.sh psql                  # a psql prompt in the database
./manage.sh admin grant manti     # dcb admin ...: grant, revoke, list, registration
./manage.sh registration closed   # open | invite | closed | config
./manage.sh config                # the settings dcb ends up with
./manage.sh down                  # remove the containers; volumes (data, uploads, certs) stay
```

`--dry-run` prints the docker commands without running them, and `-y` skips the restore
question. `BACKUP_DIR`, `BACKUP_KEEP` and `HEALTH_TIMEOUT` change where backups go, how
many are kept and how long it waits for dcb. Backups cover the database; uploaded files
stay in the `dcb-data` volume.

### With HTTPS

The official app needs HTTPS and WSS. With a domain pointed at the host and ports 80/443
(TCP) and 50000 (UDP) open, uncomment the `tls` block in `.env` (it turns on
`api.single_port` and sets the public URLs to your domain), then:

```sh
docker compose --profile tls up -d
```

Caddy gets a Let's Encrypt certificate for `DCB_DOMAIN` and forwards everything to dcb's
single port: the API, the gateway, the CDN and the voice WebSocket.

### Deploy from GitHub

`.github/workflows/docker.yml` builds and publishes the image. To have each push to `main`
also update a server, set up the server once (a checkout or copy of `docker-compose.yml`,
`docker/` and `.env` in one directory, with Docker installed), then in the repository's
settings add:

- variable `DEPLOY_HOST` (and optionally `DEPLOY_USER`, default `root`; `DEPLOY_PATH`,
  default `~/dcb`; `DEPLOY_KNOWN_HOSTS`, the server's `ssh-keyscan` line)
- secret `DEPLOY_SSH_KEY`, a private key that may log in there

The deploy job then runs `docker compose pull dcb && docker compose up -d` over SSH. It
runs in the `production` environment, so you can require approval for it there. Without
`DEPLOY_HOST` it never runs.

New GHCR packages start out private; make it public in the package's settings if servers
should pull without logging in.

Tagging `v1.2.3` also attaches `dcb` binaries for x86_64 and aarch64 Linux (glibc 2.36 or
newer, so Debian 12 / Ubuntu 22.04 and later) to the GitHub release.

## Configure it

Every setting is in [`config.example.toml`](config.example.toml), with comments. Any key can
be overridden by an environment variable: `DCB__SECTION__KEY`, for example
`DCB__REGISTRATION__MODE=invite`.

Before putting an instance on the internet, read [`SECURITY.md`](SECURITY.md): it lists
the settings that keep it safe and how to report a security problem.

The default `bus.kind = "memory"` is for one process. For several, see "Run several
processes" below.

Routes dcb doesn't know answer Discord's `404 {"message": "404: Not Found", "code": 0}`,
and a missing channel, guild, message or user answers its own code (10003, 10004, ...).
The old `api.stub_unknown_routes` setting is ignored: it answered unknown routes with
`200 []`, which clients read as an empty result and which hid real misses.

## Admin panel

dcb serves a web admin panel at `<api.public_url>/admin` (with `api.single_port`, on the
same port as everything else). From it an admin can:

- switch registration between **open**, **invite only** (a server invite code is
  needed to sign up) and **closed**, at runtime, with no restart, on every process
- see instance stats: users, new sign-ups, servers, channels, messages, database size,
  gateway connections
- find users by username, name, email, phone or id, and disable, ban (with a reason),
  unban, log out everywhere, verify their email, make or unmake admins, or delete them
- find servers by name, id or owner, and delete them
- read the audit log of every admin action (who, what, when, from which address)

Only admin accounts can log in, with their normal email or username and password, plus
a two-factor code if the account has two-factor on. Name the first admin in the config:

```toml
[admin]
users = ["manti"]          # usernames or user ids
```

or from the shell, which works on the database directly (the server needn't be running):

```sh
dcb --config dcb.toml admin grant manti      # docker: docker compose run --rm dcb admin grant manti
dcb --config dcb.toml admin list
dcb --config dcb.toml admin revoke someone
dcb --config dcb.toml admin registration closed   # open | invite | closed | config
```

The registration mode starts from `registration.mode` in the config. A change made in the
panel or with `dcb admin registration` is stored in the database and wins over the
config until you press "Use the config file's setting" (or run `admin registration
config`). While registration is closed, `POST /auth/register` answers Discord's
`400 Invalid Form Body` (code 50035) with `REGISTRATION_DISABLED` on the email, username
and phone fields, so the official clients print "Registration is closed on this server"
under the sign-up form. `GET /api/instance` reports the mode in force.

The panel's login is a cookie (HttpOnly, SameSite=Strict, `Secure` and `__Host-` prefixed
behind HTTPS) that only works for the panel, never as an API token. Every change also
needs the session's CSRF token and, from a browser, an `Origin` of this server. Logins are
rate limited like `/auth/login`, a password change or "log out everywhere" ends panel
sessions too, and an admin can't disable, ban, unadmin or delete their own account from
the panel. Serve it over HTTPS only. `admin.enabled = false` turns it off;
`admin.session_hours` sets how long a login lasts.

## Point a client at it

A client finds its servers through four values in its environment: `API_ENDPOINT`
(`//your-host/api`), `GATEWAY_ENDPOINT` (`wss://your-host-gateway`), `CDN_HOST` and
`MEDIA_PROXY_ENDPOINT` (`your-host-cdn`). How you change them depends on the client you
use; dcb does not ship or patch any client.

The official app expects HTTPS and WSS everywhere, so put a reverse proxy with TLS in front
of the API (:8080), the gateway (:8081), the CDN (:8082) and the voice WebSocket (:8083).
Then set `api.public_url`, `gateway.public_url`, `cdn.public_url` and `voice.endpoints` to
the addresses clients see, and `voice.udp_public_ip` to the address that reaches UDP port
`voice.udp_bind`.

### Behind a Cloudflare tunnel

With `api.single_port = true`, one port serves everything: `/api/...` goes to the API, a
WebSocket upgrade goes to the gateway (or to voice when it asks for voice version 4 to 8),
and every other path goes to the CDN. One tunnel then covers all of it. On a computer with
`cloudflared` and Rust installed:

```sh
scripts/cloudflare-tunnel.sh dcb.toml
```

It starts a quick tunnel to port 8080, waits for its `trycloudflare.com` address, starts dcb
with that address as every public URL, and prints the four client values:

```
API_ENDPOINT          //<host>/api
GATEWAY_ENDPOINT      wss://<host>
CDN_HOST              <host>
MEDIA_PROXY_ENDPOINT  <host>
```

A quick tunnel gets a new address every time it starts. For a fixed one, make a named
tunnel in your Cloudflare account and set the same values by hand. Voice audio is UDP,
which the tunnel doesn't carry, so calls need clients that can reach `voice.udp_public_ip`
directly, for example on the same network (the script uses this computer's first address;
set `DCB_LAN_IP` to change it).

Any setting can also come from the environment: `DCB__SECTION__KEY`, for example
`DCB__API__PUBLIC_URL=https://example.org` or `DCB__VOICE__ENDPOINTS='["example.org:443"]'`.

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

### Health, metrics and restarts

Every port answers `GET /healthz` (the process is up), `GET /readyz` (the database
answers; 503 otherwise) and `GET /metrics` (Prometheus text: gateway connections and
sessions, database pool use, runtime tasks, memory and open files; turn it off with
`api.metrics = false`). On SIGTERM or Ctrl-C a process stops accepting connections,
sends every gateway client opcode 7 (reconnect) with a resumable close, and gives open
requests up to `api.shutdown_grace_secs` to finish.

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

Calls in DMs and group DMs use the same server: joining the DM's voice starts the call
and rings the others. Go Live streams (gateway opcodes 18 to 22) get their own voice
session on the same endpoint; `voice.max_stream_viewers` caps the audience.

End-to-end encryption (DAVE, protocol version 1) is on by default (`voice.dave`). Clients
encrypt media themselves with keys from an MLS group; dcb runs the group's key exchange
as its external sender (proposes adds and removes, picks the winning commit, forwards
welcomes, and tells clients when to switch keys) and never sees media keys. When a client
without DAVE joins, the room falls back to transport encryption; when the last one leaves,
it goes back to DAVE. `scripts/compat/dpy_dave.py` checks all of this with discord.py and
the davey library: groups growing, shrinking, falling back and starting over.

Go Live rooms run the same exchange; the e2e test `dave_go_live_with_openmls` builds a
stream's group with OpenMLS clients as viewers arrive and leave.

Camera video and screen share use simulcast as Discord does: Ready gives every layer a
client offers (`streams` in Identify) its own SSRC and RTX SSRC, opcode 12 tells the others
which layers are live, and each listener gets only the layer it asks for with opcode 15
(Media Sink Wants; quality per SSRC or `any`, 0 turns a video off). Senders get opcode 15
too, saying which of their layers anyone watches, and a keyframe request when a listener
moves to another layer. Codecs offered in Select Protocol or opcode 14 decide each client's
video codec (the best one everyone else can decode; opcode 14 tells a client when that
changes), and RTP payload types are rewritten to each listener's own numbers. Opcode 16
answers with the server version; opcodes 18 and 20 introduce clients; opcode 32 (no route)
is accepted.

RTCP is relayed too: keyframe and retransmission requests (PLI, FIR, NACK) go to whoever
sends the stream they name, and every client gets receiver reports for what it sends
(loss and jitter, every `voice.rtcp_report_interval_ms`). The 8-byte UDP keepalive
ping is answered. `scripts/compat/dpy_voice.py`
checks that two discord.py clients can join a channel and hear each other, and the e2e test
`voice_camera_video_simulcast_and_codecs` covers video layers, sink wants and codecs.

Browsers connect with WebRTC (Select Protocol with `protocol: "webrtc"`), as Discord's web
client does. The client sends a cut-down SDP with its ICE credentials, DTLS fingerprint and
RTP header extensions; the Session Description answers with an `sdp` holding the server's
own credentials, certificate fingerprint and one host candidate on the voice UDP port. On
that same port dcb answers ICE checks (ICE-lite), runs DTLS as the server, and protects
media with SRTP (AES-GCM 256 or 128, or AES-CM with HMAC-SHA1). Browsers choose their own
SSRCs and announce them with opcodes 5 and 12; dcb maps them onto the SSRCs it assigned, and
rewrites payload types and header extension IDs, so browser and app users hear and see each
other. The e2e test `voice_webrtc_browser_client` runs ICE, DTLS and SRTP from a test
client, and `scripts/compat/webrtc_voice.py` has an aiortc peer and a discord.py client talk
both ways (start dcb with `DCB__VOICE__DAVE=false` and `voice.udp_public_ip` set to a
non-loopback address, since aiortc skips loopback candidates).

## End-to-end encrypted group DMs

Turn on `[e2ee] enabled = true` to let modified clients make post-quantum end-to-end
encrypted group DMs (MLS, RFC 9420, with the X-Wing ciphersuite). They are normal
group DMs, so the official app lists them and shows `[Encrypted message]`. The
protocol for client authors is in [docs/e2ee.md](docs/e2ee.md).

## Tests

```sh
cargo test --lib                        # unit tests, no database needed
createdb dcb_test
cargo test --test e2e                   # real HTTP + WebSocket against Postgres
```

The end-to-end tests use `DCB_TEST_DATABASE_URL`
(default `postgres://dcb@127.0.0.1/dcb_test`) and skip themselves if it can't be reached.
CI (`.github/workflows/ci.yml`) runs both against a Postgres service on every pull request
and push to `main`, and fails if the end-to-end tests skip.

`src/fuzz_tests.rs` feeds random and mutated input to every parser that reads client
or remote bytes (ETF, RTP/RTCP, SRTP, STUN, SDP, DAVE, voice JSON, settings protos,
uploaded images, link previews): `FUZZ_ITERS=200000 cargo test --release --lib fuzz_tests`
digs deeper, and a failure prints a `FUZZ_SEED` that replays it.

Load and soak tests drive real clients against a release build:

```sh
createdb dcb_load
scripts/load/run.sh --users 1000 --duration 60 --messages-per-sec 20 --lazy
scripts/load/run.sh --users 500 --soak 10 --duration 60   # 10 rounds; 10% of clients drop and RESUME or re-identify between rounds
```

It prints READY, send, fan-out and reconnect latencies, and the server's memory, open
files and database connections every 10 seconds; `cargo run --release --example load -- --help`
lists every option. `--gateway` takes several URLs separated by commas, one per process:
clients spread over them and RESUME on the next one, to test handover between nodes.
`scripts/load/two-nodes.sh` does that with two processes on the Postgres bus, restarting
one of them partway (or, with `OUTAGE=1`, stopping Postgres for a few seconds).

## Layout

[`ARCHITECTURE.md`](ARCHITECTURE.md) explains how the parts fit together and the
conventions API code follows.

- `src/api/`: REST routes, one file per area (`auth`, `admin` for the admin panel, `users`, `guilds`, `channels`,
  `threads`, `webhooks`, `announce`, `search`, `lookups`, `templates`, `automod`, `polls`,
  `calls`, `streams`, `stage`, `soundboard`, ...)
- `src/gateway/`: sessions, READY, ETF, compression, presence, member list
- `src/permissions.rs`: Discord's permission math, with overwrites and timeouts
- `src/bus.rs`: event fan-out between the REST side and gateway sessions
- `src/cdn.rs`: serves stored files at Discord CDN paths, takes direct uploads
- `src/voice/`: voice WebSocket, transport encryption, DAVE key exchange (`dave.rs`), UDP relay; `src/api/voice.rs`: voice states
- `src/storage.rs`: where files live (local disk), image checks; `src/s3.rs`: S3-compatible storage
- `assets/admin/`: the admin panel's page, script and styles (built into the binary)
- `migrations/`: the Postgres schema (never edit an applied migration; add a new file)
- `scripts/cloudflare-tunnel.sh`: runs dcb on one port behind a Cloudflare quick tunnel
- `Dockerfile`, `docker-compose.yml`, `docker/`: the image, a Postgres + dcb setup, its config and Caddyfile
- `.github/workflows/`: tests (`ci.yml`) and image, release and deploy (`docker.yml`)
- `scripts/compat/route_coverage.py`: rebuilds `COVERAGE.md` from a Userdoccers checkout

## Roadmap

1. Text MVP (this)
2. Avatars, icons, attachments, reactions, custom emojis, stickers, member avatars, link previews (done)
3. Threads, forums, webhooks, audit log, search, scheduled events (done)
4. Shared event bus and horizontal scaling: Postgres bus, shared rate limits and cross-node RESUME done
5. Voice and stages, DM calls, Go Live, soundboard (done)
6. Compatibility pass (in progress): templates, announcements, search tabs, notes, AutoMod
   events, DAVE done. Next: MFA (TOTP and security keys), account disable and delete,
   join requests, application commands and interactions, then trying the official app
