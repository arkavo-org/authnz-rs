# The moderator role (#182)

Identity decides who is a moderator. A service that gates moderation, such
as arks, reads the role from the person token and keeps no list of its own.

## The claim

A person token whose account holds the role carries `moderator` in
`arkavo_roles`, after `user`:

```
arkavo_roles: ["user", "moderator"]
```

Test for membership of the exact string `moderator`. Don't compare the
whole list or rely on its length: the list may gain other roles later.

### Tokens that carry it

All of these are minted from the account row at that moment and last at
most an hour:

- the passkey auth CWT from `POST /authenticate` (`aud` contains `arkavo`;
  with `OIDC_PLATFORM_AUDIENCE` set it also names the platform);
- the renewed passkey CWT from `POST /session/refresh` (it carries
  `auth_time`, the original passkey assertion);
- the passkey CWT re-minted by `POST /age-range`;
- OIDC access tokens (CWT) and id tokens (JWT) from `/oauth/token`, on the
  code exchange and on refresh. Both carry the same roles.

`GET /entities/arkavo:<uuid>` shows the role too, the same way.

### Tokens that never carry it

- the ~99-year registration token, even when a moderator adds a passkey;
- DeviceCheck assertion tokens (`aud` `arkavo:devicecheck`, `arkavo_npe`);
- agent tokens (`arkavo_roles` is `["agent"]`);
- service tokens (`client:<id>`, `["service-account"]`);
- purpose tokens (owner-KAS, game, activity), which carry no roles.

The role alone doesn't make a token a person session. Each verifier
chooses which person tokens its routes accept. arks, for example, takes
only the passkey CWTs: `aud` contains `arkavo`, no `arkavo_npe` and no
`scope`, which leaves out OIDC access tokens even though they carry the
role.

## Revocation lag

A grant or a removal takes effect at the next mint. Session renewal and the
OIDC refresh grant re-read the account row, and so does the code exchange,
so a removal lasts until the last token minted before it expires. That is
**at most 1 hour plus 60 seconds** of clock skew. Nothing is cached in
between.

## Granting and removing

Only an operator can grant or remove the role. It takes a service CWT
(`client_credentials`) of a client on `MODERATOR_ADMIN_CLIENT_IDS`, whose
secret stays on the identity host. A client on `MODERATION_CLIENT_IDS`
(arks) may not be on that list; identity refuses to start if one is. Any
other caller gets 401 (no or bad token) or 403. Every request names the
account by its UUID.

| Request | Body | Answers |
|---|---|---|
| `PUT /admin/users/:id/moderator` | `{"reason": "…"}` | 201 granted; 200 already held (the first record is kept and returned) |
| `DELETE /admin/users/:id/moderator` | `{"reason": "…"}` | 200, whether or not the account held the role |
| `GET /admin/users/:id/moderator` | none | 200 |

Removing the role also stops and erases the account's report-alert phones
([moderator-push.md](moderator-push.md)).

`reason` is required: 1 to 1024 characters, otherwise 400. An account that
doesn't exist or was deleted is 404. A concurrent change is 409; retry.

Each answer is the account's state:

```json
{
  "user_id": "5c48ded9-…",
  "moderator": true,
  "record": {
    "reason": "…",
    "granted_by": "client:<id>",
    "granted_at": 1796000000
  },
  "history": []
}
```

A removal adds `removed_by`, `removed_at` and `removal_reason` to `record`
and sets `moderator` to `false`. A grant after a removal moves that record
to `history` (oldest first). Nothing is ever deleted except by account
deletion.

**The account row is the audit record.** It keeps every grant and every
removal, each with who, when and why: the current one in `record`, earlier
ones in `history`, all returned by `GET`. A request that changes nothing
(granting the role to a holder, removing it from an account without it)
leaves the row as it is. Each change is also logged as an
`audit moderator_role` line at info level, so a server writes it only when
its operator turns on info logging. The log is never the record.
