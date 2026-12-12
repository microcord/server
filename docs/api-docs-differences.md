# Where Discord's docs and Userdoccers differ

This server is checked against two references: [Userdoccers](https://docs.discord.food)
(what the official client and user accounts send) and Discord's own developer docs
(what bots and OAuth apps send). Where they disagree, the server accepts both shapes
and answers in the one real clients expect. `COVERAGE.md` lists the routes found in
only one of the two.

## Shapes

| Topic | Discord's docs | Userdoccers | What this server does |
| --- | --- | --- | --- |
| Application identity provider type | `NONE` | `DISCORD_BOT` | Accepts both, answers `NONE` |
| PATCH application identity profile | 201 on first write, 204 after, but also says it returns the profile | 200 with the profile | 200 with the profile |
| Pins | `/channels/{id}/messages/pins` current, `/channels/{id}/pins` deprecated | Both | Serves both |
| `PATCH /guilds/{id}/members/@me/nick` | Deprecated | Still sent by older clients | Served, same as `PATCH members/@me` with `nick` |
| Batch edit command permissions | Disabled | Not listed | Answers 405, as Discord does |
| Invite `target_users` and `role_ids` | Documented | Not listed | Implemented: invites limited to chosen users, invites that hand out roles |
| `/oauth2/applications/@me` | Bot token | Not listed | Served |

## Gateway events never sent

- `SUBSCRIPTION_CREATE`, `SUBSCRIPTION_UPDATE`, `SUBSCRIPTION_DELETE`: nothing is sold here,
  so no subscription can exist. The SKU subscription routes answer `Unknown SKU subscription`.
- `GUILD_SOUNDBOARD_SOUNDS_UPDATE`: no route changes many sounds at once, so single
  `GUILD_SOUNDBOARD_SOUND_CREATE/UPDATE/DELETE` events cover every change.

Every other event in Discord's gateway docs is sent, and every send opcode is handled.
