# Security

## Reporting a problem

Please report security problems privately, not in a public issue.

- **Contact:** _TODO: add an email address or a private reporting link._

Say what you found, how to reproduce it, and which commit or release you ran. You'll get
an answer within a few days. Please give the project a reasonable time to ship a fix before
you publish details.

## Supported versions

Only the latest commit on `main` gets fixes.

## Running it safely

The defaults in `config.example.toml` are meant to be safe on the open internet, except
where a value can only come from you. Before exposing an instance:

1. **Set `security.token_secret`** to at least 32 random characters
   (`openssl rand -hex 32`). The server refuses anything shorter. It signs every login
   token, so keep it out of logs and version control, and change it only if it leaks
   (changing it signs everyone out).
2. **Put TLS in front.** The server speaks plain HTTP and WebSocket; run it behind a
   reverse proxy or tunnel that terminates TLS. Discord clients won't connect without it.
3. **List your proxy in `rate_limits.trusted_proxies`**, and nothing else. Without it,
   every client looks like the proxy and shares one set of rate limits. Listing an address
   that clients can reach directly lets anyone choose their own IP address.
4. **Keep `rate_limits.enabled = true`.** With more than one API process, set
   `rate_limits.store = "postgres"` so limits hold across all of them.
5. **Set `api.cors_origins`** to the web client origins you serve, instead of `["*"]`.
   With `*`, browsers never send credentials cross-origin.
6. **Leave these off:** `embeds.allow_private_networks` and
   `applications.allow_private_endpoints`. Turning them on lets users make the server
   send requests to your internal network. Add internal names to `embeds.blocked_hosts`
   too. If you route link previews through `embeds.proxy`, have the proxy block private
   addresses, because the server can only check IP literals then.
7. **Text messages cost money.** Keep `sms.max_per_hour` and
   `sms.max_per_user_per_hour` set. Set `sms.allowed_prefixes` to the countries your users
   are in, so nobody can run up a bill by requesting codes for premium-rate numbers. Never
   use the `log` provider in production: the log shows every code.
8. **Send mail through a real server** (`mail.smtp_url`). Without one, reset links and
   codes are written to the log, and anyone who can read the log can take over accounts.
9. **Put a caching proxy or CDN in front of the CDN role** (`cdn`), and serve it from its
   own domain, not the API's. Stored files are sent with a sandboxing
   `Content-Security-Policy`, but a separate origin is the stronger protection.
10. **Keep the database private.** Only the server processes need to reach Postgres, and
    the database user needs no rights beyond its own database.
11. **Keep admin accounts few and protected.** Admins (set with `admin.users` or
    `dcb admin grant`) can disable, ban and delete any account and delete any server
    from `/admin`. Turn on two-factor for them; the panel then asks for a code at login.
    Only open the panel over HTTPS, and set `admin.enabled = false` if you don't use it.
12. **Back up** the database and the `cdn` storage (or the S3 bucket) regularly.

## What the server protects against

These are covered by tests in `tests/e2e.rs` and the unit tests next to the code.

- **Accounts:** passwords hashed with Argon2; login limits per address and per account;
  two-factor (authenticator, security keys, backup codes, SMS) with a fresh check before
  sensitive changes, including putting a new phone number on an account; reset and
  one-time login links that work once, expire, and stop working when the address or
  password changes; codes whose tries are counted atomically.
- **Permissions:** channel overwrites can only grant or deny what the editor holds;
  moderation actions check rank and the matching permission; timeouts and AutoMod
  quarantine limit every action, not just sending messages; user-installed apps act with
  the member's permissions; OAuth2 tokens are limited to their app and scopes.
- **Outbound requests:** link previews, webhooks and interaction endpoints refuse private
  addresses by default, follow a limited number of redirects, and read capped bodies
  (counted after decompression).
- **Resource use:** rate limits on every route, gateway message limits, capped payload,
  ETF depth and frame sizes, bounded queues per connection, AutoMod regexes compiled with
  size limits, caps on overwrites, upload slots, lobbies, identities and voice state kept
  per connection.
- **Secrets:** tokens, signatures and codes are compared in constant time; mailed secrets
  are stored hashed.

## Sessions and app access

- A password change logs out every other session and closes its gateway connection.
- A password reset (by mail or text) logs out every session and removes every app's access.
- OAuth2 refresh tokens are replaced on each use and stop working after
  `applications.refresh_token_days` (30 by default).
- Public OAuth2 clients (no secret) never get `role_connections.write`.

## Known limits

- Not yet tested against the official Discord clients end to end (they need TLS).
- Voice across several servers (`voice` roles on more than one host) hasn't been tested
  under load.
- An email verification link also signs the account in when two-factor is off, as on
  Discord, so a mistyped address at sign-up gives its owner a way in.
