# Monthly pseudonyms for the activity log (#172)

Approved by the owner on 2026-12-04. Not yet agreed with the activity and platform teams.

Each account gets one random secret. Its pseudonym for a month is an HMAC of that month. Deleting the account deletes the secret, and with it the link to every entry.

This differs from the issue in two ways:

- **One token per month**, not one token with many months. A token with several months would show that they belong to the same person.
- **No account ID in the token.** Services that log its claims then have no link to keep, so erasure doesn't depend on how long they keep logs.

## The secret

- 32 random bytes, in a new attribute `activity_secret` on the account's `credentials` row. No new table.
- Sealed with the KMS sealer that Patreon and Apple tokens use, bound to the account ID. Someone who can read the table still can't work out pseudonyms. This costs one KMS call per request, and both routes below answer 503 if `PATREON_KMS_KEY_ID` isn't set.
- Created the first time it's needed, by a token request or a KAS lookup. The write only succeeds if there's no secret yet. A request that loses the race reads the winner's, so both get the same one.
- Never logged, and never in a token or an API answer.

## The pseudonym

`owner-` and the first 16 bytes, in lowercase hex, of:

```
HMAC-SHA384(secret, "arkavo-log-reader-v1\n" + month)     month is UTC, as YYYY-MM
```

| Secret | Month | Pseudonym |
|---|---|---|
| 32 `0x01` bytes | `2026-12` | `owner-3af1029a32ed1ce5bcff543ab88c7631` |
| 32 `0x01` bytes | `2027-01` | `owner-edd9f8aac5ae5776334f56f9b7a16397` |

The full value is `https://arkavo.net/attr/log-reader/value/owner-…`. `is_derived_only` covers the whole `log-reader` attribute, so no value can be stored on an account or delegated to an agent. That includes `audit-` values, until it's decided how auditors get them.

## Activity tokens: `POST /activity/tokens`

The app sends its passkey token in `X-Auth-Token`, as for `POST /owner-kas/token`. The account must be live.

```
{ "audience": "activity:service", "months": ["2026-12", "2026-11"] }
```

`months` has 1 to 12 different months, none in the future. The answer has one token for each:

```
{ "tokens": [ { "month": "2026-12", "owner": "https://arkavo.net/attr/log-reader/value/owner-…", "token": "…" } ],
  "expires_at": 1796430000 }
```

- **Format:** a CWT like the game token, with content type `application/activity+cwt`.
- **Audience:** `activity:service` for the activity service, or `activity:kas` for the platform's KAS. They're separate so that the activity service can't use a person's token to decrypt their entries. The allowed values come from a new setting, `ACTIVITY_TOKEN_AUDIENCES`, and startup refuses any that another token uses. Unset: 503.
- **Lifetime:** 15 minutes.
- **Claims:** `iss`, `sub` (the month's pseudonym, `owner-…` without the URL), `aud`, `exp`, `iat`, `cti` and `arkavo_entitlements` (that month's value only).
- **No `cnf`:** the same key in every month's token would link the months. So a stolen token works until it expires.

The app uses the current month's token to publish, and the token for an entry's month to read it.

| Status | When |
|---|---|
| 400 `invalid_request` / `invalid_audience` / `invalid_month` | The body, audience or a month is wrong |
| 401 `unauthorized` | No valid passkey token, or the account is deleted |
| 429 `rate_limited` | More than 30 requests from the account in a minute |
| 503 `activity_tokens_unavailable` | Not configured |

## KAS lookup: `POST /activity/owner`

A KAS sends its service token and the content owner's account ID, and gets this month's pseudonym:

```
{ "account": "<uuid>" }
{ "owner": "https://arkavo.net/attr/log-reader/value/owner-…", "month": "2026-12", "expires_at": 1796433600 }
```

- Only clients in a new setting, `ACTIVITY_OWNER_CLIENT_IDS`, may call it. Empty: 403.
- It gives only the current month, so a leaked service credential can't recover past ones.
- `expires_at` is an hour away, or the end of the month if that's sooner. A KAS may keep the answer in memory until then. It must never log it or write it to disk.
- The entry's time must be in `month`. If the month has changed, the KAS asks again.
- An unknown or deleted account gets 404. The KAS then uses a random `owner-` value, so nobody can read the entry as its owner.
- If identity can't be reached and the KAS has no answer in memory, it doesn't release the key. The activity repo's tests treat a key release that can't be logged the same way.

Both routes answer with `Cache-Control: no-store`.

## Deletion

`DELETE /account` already replaces the whole `credentials` row in one write, so the secret goes at once and needs no cleanup step. Tokens already issued work for up to 15 minutes. A KAS can keep using the old pseudonym for up to an hour, for entries nobody can read.

**Backups** of `credentials` hold the secret too, so any deployment that makes them must:

- Keep them for at most 35 days. Erasure is complete when the last one expires.
- After a restore, delete every account whose handle is marked `retired_at` in `handles` again before serving requests. Never restore `handles` from the same backup, or that record is lost.

## Who could still link an account to its entries

| Who | What they see |
|---|---|
| Identity | The account and its months, while the account exists. It must not log pseudonyms. |
| A KAS | The owner's account and this month's pseudonym, in memory for up to an hour |
| The activity service and the platform | Pseudonyms only. Tokens requested together share a time and an IP address, so request logs still need short retention. |

## Changes in other repositories

- **opentdf-platform** refuses every token with a content type, and accepts one audience per issuer. It needs:
  - to accept `application/activity+cwt` with audience `activity:kas`, both when Rewrap checks the caller's token and when it looks up their entitlements;
  - the `log-reader` definition, granted from `arkavo_entitlements`.
- **activity:** `activity-pepd` accepts this token type, and uses `sub` where it uses the account ID today. Its keys already last one calendar month, so this fits. Deleting links covers one month per token.
- **arkavo-rs#175:** as written there, and nothing more: `arks` forwards Rewrap without checking the token. The decision logs would hold pseudonyms without account IDs.
- **Service client** for the activity read service: an OIDC client in `start.sh`, no code.

## Build order

1. The secret, the pseudonym and the KAS lookup. No platform change needed.
2. Step 1 of #156: one shared core for the owner-KAS and game tokens.
3. The activity token, built on that core. It can be used once the platform and `activity-pepd` accept it.

## Decisions

The owner approved all of these on 2026-12-04:

1. The activity token has its own type and audience, and the platform changes to accept it.
2. One token per month, without the account ID.
3. Step 1 of #156 comes before the token.
4. A KAS refuses a key when it can't look up the owner.
5. A passkey token is enough to get activity tokens.
