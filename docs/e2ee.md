# Microcord end-to-end encryption (version 1)

This is the spec for client authors. It covers everything a client needs to
make, join and read post-quantum end-to-end encrypted group DMs on a Microcord
server. The server code lives in `src/e2ee/` and `src/api/e2ee.rs`; the test
`tests/support/e2ee.rs` drives the whole flow with three OpenMLS clients and is a
working reference.

## In one paragraph

An encrypted chat is a normal group DM (channel type 3) with an extra
`microcord_e2ee` object. Its members' devices form an [MLS](https://www.rfc-editor.org/rfc/rfc9420)
group (RFC 9420) using the post-quantum hybrid ciphersuite
`MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (0x004D: X-Wing = ML-KEM-768 +
X25519). Messages go through the normal message routes, with the MLS ciphertext
in a `microcord_e2ee` field and a placeholder as `content`. Key material
(identity keys, devices, key packages, commits, welcomes) goes through extra
routes under `/api/v{n}/microcord/e2ee/`. The server is a delivery service: it
orders commits, hands out key packages and welcomes, and checks that only real
members' devices join, but it never holds a key that can read a message.

The official Discord app keeps working: it lists the chat, shows
`[Encrypted message]` for each message and `encrypted.bin` for each attachment,
can react, and gets a clear error if it tries to send.

## Conventions

- Routes are relative to `/api/v9` (any supported version works, and `/api`).
  All need the usual `Authorization` header.
- Binary values are base64. The server sends standard base64 with padding and
  accepts standard or URL-safe, padded or not.
- IDs are snowflake strings, as everywhere else in the API.
- `user_id` and `device_id` are unsigned 64-bit integers when they go into bytes,
  big-endian.
- `||` below means byte concatenation.
- Errors use Discord's shapes. Field problems are `400` with code `50035` and
  `errors.<field>._errors[].code` set to one of the `MICROCORD_E2EE_*` codes in
  [Errors](#errors). Other errors carry a numeric code in the 900000 range.
- `GET /microcord/e2ee/info` tells you whether encryption is on. When the server
  has it off, every route answers `400` with code `900003`.

## Library choice

Any RFC 9420 implementation that speaks the X-Wing suite works. Known good:

- **Rust:** [OpenMLS](https://github.com/openmls/openmls) with the
  `openmls_libcrux_crypto` provider and its `draft-ietf-mls-pq-ciphersuites`
  feature (the pure-Rust `openmls_rust_crypto` provider has no X-Wing). OpenMLS
  leaves the post-quantum suites out of its default leaf capabilities unless its
  own feature is on, so set the capabilities yourself (see the test).
- **Mobile and web:** wrap the same Rust core with uniffi (Kotlin/Swift) or
  wasm-bindgen.
- **Identity signatures:** any Ed25519 library plus ML-DSA-65 (FIPS 204), for
  example `ed25519-dalek` and `ml-dsa` in Rust, or libcrux's ML-DSA.

## 1. Identity and devices

Each user has one **identity**: an Ed25519 key and an ML-DSA-65 key. Both sign
everything the identity vouches for, so a break of either one alone isn't
enough to forge it. Each install of a client is a **device** with its own MLS
signature key (Ed25519, as the ciphersuite requires), certified by the identity.

### Upload the identity

`PUT /microcord/e2ee/users/@me/identity`

```json
{
  "ed25519_public_key": "<32 bytes>",
  "mldsa65_public_key": "<1952 bytes>",
  "ed25519_signature": "<64 bytes>",
  "mldsa65_signature": "<3309 bytes>",
  "replace": false
}
```

Both signatures are over

```
"microcord-e2ee-identity-v1" || user_id (8 bytes) || ed25519_public_key || mldsa65_public_key
```

ML-DSA signatures are the pure variant with an empty context string.

Uploading the same keys again is fine. Uploading different keys needs
`"replace": true`; that deletes every device of the user (the server proposes
removing them from every group) and tells the user's peers. Clients should show
a warning when a contact's identity changes.

`GET /microcord/e2ee/users/{user_id}/identity` returns
`{user_id, ed25519_public_key, mldsa65_public_key}`, or `404` with code `900006`.

The identity's private keys are the user's long-term secret. Keep them in the
platform keystore, and let users move them to a new install (for example with a
QR code between devices). Losing them means making a new identity, which every
contact sees as a change.

### Register a device

`POST /microcord/e2ee/users/@me/devices` → `201`

```json
{
  "signature_key": "<32-byte Ed25519 public key: the device's MLS signature key>",
  "created_ms": 1765000000000,
  "ed25519_signature": "<identity Ed25519 signature>",
  "mldsa65_signature": "<identity ML-DSA-65 signature>",
  "name": "Pixel 9"
}
```

Both signatures are over

```
"microcord-e2ee-device-v1" || user_id (8 bytes) || signature_key (32 bytes) || created_ms (8 bytes)
```

The answer is a **device object**:

```json
{
  "id": "1450000000000000000",
  "user_id": "1449000000000000000",
  "signature_key": "...",
  "name": "Pixel 9",
  "created_ms": "1765000000000",
  "ed25519_signature": "...",
  "mldsa65_signature": "...",
  "credential_identity": "<16 bytes: user_id || device_id>"
}
```

A user has at most `limits.max_devices_per_user` devices (default 10). The same
signature key can't be registered twice.

- `GET /microcord/e2ee/users/{user_id}/devices` lists a user's devices.
- `DELETE /microcord/e2ee/users/@me/devices/{device_id}` removes one (its key
  packages and welcomes go with it, and the server proposes removing it from
  every group it's in).

### The MLS credential

Every leaf a device makes (key packages, commits) uses a **basic credential**
whose identity is exactly the 16 bytes `user_id || device_id`, and the device's
registered signature key. The server refuses anything else.

**Clients must check members themselves.** For every leaf in a group (after a
welcome, and after every commit that adds someone), split the credential into
user and device, fetch that user's identity and devices, and check that:

1. the device exists, its `signature_key` equals the leaf's signature key, and
   both of its certificate signatures verify with the user's identity keys;
2. the user is a recipient of the channel.

If a check fails, don't send into that group and warn the user. The server
enforces the same rules, but a client must not have to trust it.

### Fingerprints

To let people compare identities out of band, show each user's fingerprint as
30 digits: take `SHA-256("microcord-e2ee-fingerprint-v1" || user_id (8 bytes) ||
ed25519_public_key || mldsa65_public_key)`, split its first 30 bytes into six
5-byte big-endian numbers, and print each one modulo 100000 as five digits. The
safety number of a pair of users is the two fingerprints, lower user id first.

## 2. Key packages

Others add a device to a group by claiming one of its key packages. Keep a
supply on the server.

`POST /microcord/e2ee/users/@me/devices/{device_id}/key-packages`

```json
{ "key_packages": ["<MLSMessage(KeyPackage)>", "..."], "last_resort": "<MLSMessage(KeyPackage)>" }
```

- Each key package is an `MLSMessage` wrapping a `KeyPackage` (a bare
  `KeyPackage` is accepted too), at most `limits.key_package_max_bytes`.
- Its leaf must carry this device's credential and signature key, its ciphersuite
  must be one the server allows, and both of its signatures must verify.
- A device keeps at most `limits.key_packages_per_device` unclaimed packages
  (default 200). Uploading 100 at first and topping up is a good rhythm.
- The `last_resort` package is handed out when the normal ones run out and is
  never used up. A new upload replaces it. Clients should rotate it now and then.
- The answer, and `GET .../key-packages/count`, is
  `{device_id, count, last_resort}` (`last_resort` is a boolean).

When a device's supply drops below `key_packages_low` (default 10), its user's
sessions get `MICROCORD_E2EE_KEY_PACKAGES_LOW` `{device_id, count}`.

### Claim key packages

`POST /microcord/e2ee/key-packages/claim`

```json
{ "channel_id": "...", "user_ids": ["..."], "device_ids": ["..."] }
```

You get one package for every device of the listed users and every listed
device, but only for recipients of that encrypted channel and only in the
channel's ciphersuite. Up to 100 at once.

```json
{
  "key_packages": [{ "user_id": "...", "device_id": "...", "key_package": "<MLSMessage>" }],
  "missing_device_ids": ["devices with no package left"]
}
```

## 3. Encrypted channels

### Make one

`POST /users/@me/channels`, the normal route, with one extra field:

```json
{ "recipients": ["user id", "..."], "microcord_e2ee": { "ciphersuite": 77 } }
```

`ciphersuite` may be a number, a name, or left out for the server's first
allowed suite. Every member, the creator included, needs at least one device.

An encrypted chat is always a new group DM, even with one other person: it never
reuses or replaces the plain DM between two users, and plain DMs never turn into
encrypted ones.

The channel object (here and everywhere else channels appear, READY included)
gets:

```json
"microcord_e2ee": { "version": 1, "ciphersuite": 77, "group_id": "<8 bytes>" }
```

The MLS group id is the channel id as an 8-byte big-endian number.

### Group setup

The creator builds the group locally:

- group id from the channel, the channel's ciphersuite;
- group context extension `external_senders` whose **first** entry is the
  server's, from `GET /microcord/e2ee/info` → `external_sender.tls` (a
  TLS-serialized `ExternalSender`; its key is also given as `signature_key` and
  its credential is basic with identity `microcord-e2ee-server`);
- the ratchet tree extension in GroupInfo (so new devices can join by external
  commit);
- handshake messages as `PublicMessage` (OpenMLS: `MIXED_PLAINTEXT_WIRE_FORMAT_POLICY`,
  which sends commits in plaintext and still encrypts application messages).
  The server reads commits to keep its view of the group; they carry no message
  content.

Then it claims key packages for every other member and commits the adds (next
section). The group's creator is leaf 0 and makes the first commit.

### Commits

`POST /microcord/e2ee/channels/{channel_id}/commits`

```json
{
  "device_id": "...",
  "commit": "<MLSMessage(PublicMessage) carrying the commit>",
  "welcome": "<MLSMessage(Welcome)>, only when the commit adds devices",
  "group_info": "<MLSMessage(GroupInfo) for the epoch the commit makes>"
}
```

The **first commit for an epoch wins**. On success you get
`{id, epoch}` (the new epoch): merge your pending commit. Otherwise you get

```json
409 { "code": 900001, "message": "...", "epoch": 7 }
```

Throw your pending commit away, catch up on handshakes (below), and try again if
it's still needed.

The server refuses (400) a commit unless:

- it's for this group and the current epoch, sent by a member's leaf that is the
  given device (the first commit comes from leaf 0), or it's an external commit
  by a device of a recipient;
- any update path leaf is this device with its registered key;
- every Add is a key package of a current recipient's device, in the channel's
  ciphersuite, with that device's registered key, and not already in the group;
- Removes by value only remove the sender's own user's devices, or devices that
  are gone or whose user left (removing a member who is still in the channel
  goes through the recipients route, below);
- it includes, by reference, **every** removal the server proposed in this
  epoch, and no other proposal by reference;
- it has no Update, PreSharedKey, ReInit or GroupContextExtensions proposals
  (ExternalInit only in an external commit);
- `welcome` is there when it adds devices;
- `group_info` is for the epoch after the commit, in the channel's suite, with
  the server as the first external sender.

Each added device gets the welcome through `MICROCORD_E2EE_WELCOME_CREATE`.

### Handshakes and catching up

Every accepted commit and every server proposal is a **handshake**, sent to the
channel's recipients as `MICROCORD_E2EE_HANDSHAKE_CREATE` and kept for reading
back:

`GET /microcord/e2ee/channels/{channel_id}/handshakes?after={id}&limit=100`

```json
[{
  "id": "...", "channel_id": "...", "epoch": 6,
  "kind": "commit" | "proposal",
  "sender_device_id": "device that committed, null for server proposals",
  "data": "<MLSMessage(PublicMessage)>"
}]
```

`epoch` is the epoch the handshake belongs to (a commit moves the group from
`epoch` to `epoch + 1`). Apply them in id order: process proposals and store
them as pending, process and merge commits, skip ones for epochs you've passed
and commits your own device sent (you merged those on success). Remember the
last id you applied; after a reconnect, read from there.

`GET /microcord/e2ee/channels/{channel_id}/group-info` returns
`{channel_id, ciphersuite, epoch, group_info, leaves}`: the latest GroupInfo and
which device sits in each leaf (null for blank leaves).

### Welcomes

`GET /microcord/e2ee/users/@me/welcomes?device_id={id}` lists pending welcomes
`{id, device_id, channel_id, epoch, data}`; `DELETE .../welcomes/{id}` drops one
once you've joined. They also arrive live as `MICROCORD_E2EE_WELCOME_CREATE`.

### Membership

Membership follows the channel's recipients:

- **Adding someone** is the normal `PUT /channels/{id}/recipients/{user_id}`.
  The server refuses people with no devices (`MICROCORD_E2EE_NO_DEVICES`). Then
  any member claims the newcomer's key packages and commits the adds.
- **Removing someone or leaving** is the normal `DELETE
  /channels/{id}/recipients/{user_id}` or `DELETE /channels/{id}`. The server then
  proposes removing each of that user's devices, signed as the external sender,
  and the next commit must include those proposals. Members should commit them
  soon: a good rule is that the member with the lowest leaf index commits after
  a random 0 to 2 second wait, and anyone else does if nobody has after 10
  seconds. Races are harmless: one wins, the rest get `409`.
- **A user's new device** joins by external commit: read the group info, make an
  external commit (it may also remove the same device's old leaf), and send it
  to the commits route. Or any member may add it from a claimed key package.
  Peers learn about new and removed devices from `MICROCORD_E2EE_DEVICES_UPDATE`
  `{user_id, devices}`.
- **Removing a device** (`DELETE .../devices/{id}`) makes server proposals in
  every group the device is in.

New devices can't read messages from before they joined. That is how MLS keeps
past messages safe; clients keep their own decrypted history locally.

## 4. Messages

### Sending

`POST /channels/{channel_id}/messages`, the normal route:

```json
{
  "microcord_e2ee": {
    "ciphertext": "<MLSMessage(PrivateMessage) application message>",
    "mentions": ["user ids to ping (optional)"]
  },
  "nonce": "...",
  "message_reference": { "message_id": "..." },
  "attachments": [...]
}
```

- The ciphertext must be an application message for this group, from an epoch
  no more than 3 behind the current one, at most `limits.ciphertext_max_bytes`.
- `content`, `embeds`, `sticker_ids`, `poll`, `components` and `tts` must be
  left out; they go inside the ciphertext.
- `mentions` is the client's choice. Listed users who are recipients get pinged
  and badged as usual; leave it out to keep mentions private (then only the
  author of a replied-to message is pinged, as `allowed_mentions.replied_user`
  says). `@everyone` and role mentions are never parsed.
- Replies (`message_reference`), `nonce`, reactions, pins and typing work as for
  any message and stay plain.
- Without `microcord_e2ee`, the server answers `403` code `900007`, unless the
  server owner turned `refuse_plaintext` off.

The stored message has `content` set to the placeholder and:

```json
"microcord_e2ee": { "version": 1, "epoch": 6, "ciphertext": "..." }
```

Link previews are never fetched for encrypted chats.

### Editing

`PATCH /channels/{channel_id}/messages/{message_id}` with
`{"microcord_e2ee": {"ciphertext": "...", "mentions": [...]}}` replaces the
ciphertext (a new application message carrying the whole new payload) and sets
`edited_timestamp`. Plain `content` edits are refused.

### The plaintext inside

Every application message carries one UTF-8 JSON object, so clients can read
each other:

```json
{
  "v": 1,
  "content": "message text, same markdown as Discord",
  "embeds": [],
  "attachments": [ { "...": "see below" } ],
  "sticker_ids": [],
  "edit_of": "message id, only on edits"
}
```

Unknown keys must be ignored. Readers should show `content` for unknown `v`.

### Attachments (images, video, files, voice messages)

Upload attachments the normal ways (multipart `files[n]`, or the
`/attachments` upload URLs). In an encrypted message the server stores each one
as `encrypted.bin`, `application/octet-stream`, with no size in pixels,
description or spoiler flag, whatever the client sent. The real details go in the
ciphertext:

```json
{
  "index": 0,
  "filename": "cat.png",
  "content_type": "image/png",
  "size": 48213,
  "key": "<32 random bytes>",
  "nonce_prefix": "<7 random bytes>",
  "sha256": "<SHA-256 of the encrypted file>",
  "width": 800, "height": 600,
  "duration_secs": 3.2,
  "waveform": "<voice messages: Discord's waveform bytes>",
  "description": "alt text",
  "spoiler": false,
  "thumbnail": { "index": 1, "key": "...", "nonce_prefix": "...", "sha256": "...", "width": 64, "height": 48, "content_type": "image/jpeg" }
}
```

`index` is the attachment's position in the message's `attachments`. Each file
(and each thumbnail, uploaded as its own attachment) is encrypted with its own
fresh key using AES-256-GCM in the STREAM construction:

- split the plaintext into 65536-byte chunks (the last may be shorter, or empty
  for an empty file);
- chunk `i` is sealed with nonce `nonce_prefix (7) || i as u32 big-endian (4) ||
  last (1)`, where `last` is 1 for the final chunk and 0 otherwise, and no
  associated data;
- the encrypted file is the sealed chunks back to back (each 16 bytes longer).

This lets clients stream and seek video, and stops truncation. Before
encrypting, strip image metadata (EXIF, location). Make thumbnails small
(about 64 px) so chats load fast.

## 5. Gateway

Opt in at Identify:

```json
{ "op": 2, "d": { "token": "...", "microcord": { "e2ee": 1 } } }
```

Only sessions that opted in get the `MICROCORD_E2EE_*` events, so the official
app never sees an unknown event. READY then also has:

```json
"microcord_e2ee": {
  "version": 1,
  "has_identity": true,
  "devices": [ "<device objects of this user>" ],
  "pending_welcomes": 0,
  "key_package_counts": { "<device id>": 57 }
}
```

| Event | Payload | Who gets it |
| --- | --- | --- |
| `MICROCORD_E2EE_HANDSHAKE_CREATE` | handshake object | channel recipients |
| `MICROCORD_E2EE_WELCOME_CREATE` | welcome object | the added device's user |
| `MICROCORD_E2EE_DEVICES_UPDATE` | `{user_id, devices}` | the user and everyone sharing an encrypted chat with them |
| `MICROCORD_E2EE_KEY_PACKAGES_LOW` | `{device_id, count}` | the device's user |

Encrypted messages come through the normal `MESSAGE_CREATE` and
`MESSAGE_UPDATE` with their `microcord_e2ee` field.

## 6. A client's checklist

1. On first run: make (or restore) the identity, upload it, make the device's
   signature key, register the device, upload key packages.
2. Identify with `microcord.e2ee = 1`. From READY: top up key packages, read
   pending welcomes, and for each encrypted channel you're in but not in the
   group of, join by external commit.
3. Apply `HANDSHAKE_CREATE` as it arrives; on reconnect, read handshakes from
   the last id you applied.
4. Commit server proposals promptly, using the rule above.
5. Verify every leaf against identities and devices, and warn on identity
   changes.
6. Decrypt each message once and keep the plaintext locally; MLS can't decrypt
   the same message twice.
7. Encrypt attachments as above before uploading.

## Errors

| Code | Meaning |
| --- | --- |
| `900001` | `409`: the commit was for an old epoch; `epoch` has the current one |
| `900002` | the channel isn't end-to-end encrypted |
| `900003` | encryption is off on this server |
| `900005` | too many devices |
| `900006` | no identity uploaded (or unknown identity) |
| `900007` | `403`: plain message into an encrypted chat |

Field error codes (inside `50035` errors): `MICROCORD_E2EE_INVALID` (bad value,
the message says why), `MICROCORD_E2EE_NO_DEVICES`, `MICROCORD_E2EE_NOT_RECIPIENT`,
`MICROCORD_E2EE_PLAINTEXT` (plain parts next to a ciphertext),
`MICROCORD_E2EE_NOT_ENCRYPTED` (`microcord_e2ee` on a plain channel).

## Server settings

The `[e2ee]` section of `dcb.toml` (see `config.example.toml`). It's off by
default. Notable keys: `ciphersuites` and `require_post_quantum`,
`refuse_plaintext`, `require_devices_to_add`, `plaintext_mentions`,
`placeholder_text`, `handshake_retention_days`, and `external_sender_seed` (hex;
empty derives it from `security.token_secret` so every node agrees; changing it
breaks existing groups' server proposals).

## What the server can and can't see

It sees who is in which chat, when messages are sent and how big they are,
which mentions a client chose to send, reactions, and the chat's name and icon.
It can't read message text, attachments or their names and types, and can't add
a device to a group without its owner's identity key signing it.
