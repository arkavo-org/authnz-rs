# Activity-log pseudonyms and tokens

**Draft:** not yet agreed with the activity and platform teams.

authnz-rs#172. Who may read an [activity log](https://github.com/arkavo-org/activity) entry is written in its policy, which anyone holding the entry can read. So the policy names a pseudonym that changes every calendar month (UTC), never the account. Deleting the account deletes the link to all of them.

A KAS asks for the pseudonym it names in an entry (`POST /activity/owner`). A person's app gets tokens to publish and read their own activity (`POST /activity/tokens`). The reasons behind the design are in [the #172 spec](superpowers/specs/2026-12-04-activity-pseudonyms-design.md).

## The pseudonym

Each account has a random 32-byte secret that never leaves identity. Its pseudonym for a month is `owner-` and the first 16 bytes, in lowercase hex, of:

```
HMAC-SHA384(secret, "arkavo-log-reader-v1\n" + month)     month as YYYY-MM
```

| Secret | Month | Attribute value |
|---|---|---|
| 32 `0x01` bytes | `2026-12` | `https://arkavo.net/attr/log-reader/value/owner-3af1029a32ed1ce5bcff543ab88c7631` |
| 32 `0x01` bytes | `2027-01` | `https://arkavo.net/attr/log-reader/value/owner-edd9f8aac5ae5776334f56f9b7a16397` |

## KAS lookup: `POST /activity/owner`

When a KAS releases a key, it logs that for the content's owner. It asks identity for the owner's pseudonym:

```
POST /activity/owner
X-Auth-Token: <service token>

{ "account": "<account uuid>" }
```

The service token comes from `client_credentials`, and its client must be in `ACTIVITY_OWNER_CLIENT_IDS`. Only the current month can be asked for.

| Status | Body | When |
|---|---|---|
| 200 | `{"owner": "https://arkavo.net/attr/log-reader/value/owner-…", "month": "2026-12", "expires_at": <unix s>}` | Found |
| 400 | `{"error":"invalid_request"}` | The body isn't `{account}` |
| 401 | `{"error":"unauthorized"}` | No valid token |
| 403 | `{"error":"forbidden"}` | Not a service token, or its client isn't listed |
| 404 | `{"error":"unknown_account"}` | No such account, or it's deleted |
| 500 | `{"error":"server_error"}` | The secret couldn't be read or created |
| 503 | `{"error":"activity_unavailable"}` | `PATREON_KMS_KEY_ID` isn't set |

Every response is `Cache-Control: no-store`.

### Rules for a KAS

- **Keep the answer in memory only, and only until `expires_at`** (an hour, or the end of the month if that's sooner). Never log it or write it to disk: next to an account ID, it's the link that deleting the account must erase.
- **The entry's time must be in `month`.** If the month has changed, ask again.
- **On 404, use a random `owner-` value.** Then nobody can read the entry as its owner.
- **If identity can't be reached** and there's no answer in memory, don't release the key.

## Activity tokens: `POST /activity/tokens`

The app sends the person's passkey token:

```
POST /activity/tokens
X-Auth-Token: <passkey auth token>

{ "audience": "activity:service", "months": ["2026-12", "2026-11"] }
```

- **`audience`**: `activity:service` for the activity service, or `activity:kas` for the KAS that opens entries. It must be listed in `ACTIVITY_TOKEN_AUDIENCES`.
- **`months`**: 1 to 12 different months as `YYYY-MM`, none in the future (UTC).

The answer has one token for each month, in the order asked. Publish with the current month's token. Read an entry with the token for the entry's month.

| Status | Body | When |
|---|---|---|
| 200 | `{"tokens": [{"month": "2026-12", "owner": "https://arkavo.net/attr/log-reader/value/owner-…", "token": "<base64url>"}], "expires_at": <unix s>}` | Minted |
| 400 | `{"error":"invalid_request"}` | The body isn't `{audience, months}` |
| 400 | `{"error":"invalid_audience"}` | The audience isn't listed |
| 400 | `{"error":"invalid_month"}` | A month is malformed, repeated or in the future, or there are none or more than 12 |
| 401 | `{"error":"unauthorized"}` | No valid passkey token, or the account is deleted |
| 429 | `{"error":"rate_limited"}`, `Retry-After` | More than 30 requests from the account in a minute |
| 500 | `{"error":"server_error"}` | The secret couldn't be read or created |
| 503 | `{"error":"activity_tokens_unavailable"}` | `ACTIVITY_TOKEN_AUDIENCES` or `PATREON_KMS_KEY_ID` isn't set |

Every response is `Cache-Control: no-store`.

### The token

A CWT: CBOR tag 61 around a COSE_Sign1, ES256, with `kid` (a key in `/.well-known/cose-keys`) and content type `application/activity+cwt` in the protected header. The payload has exactly these claims:

| Claim | Value |
|---|---|
| `iss` (1) | Identity's issuer URL |
| `sub` (2) | The month's pseudonym, `owner-` and 32 lowercase hex digits |
| `aud` (3) | The one audience asked for |
| `exp` (4), `iat` (6) | Unix seconds, 15 minutes apart |
| `cti` (7) | 16 random bytes |
| `arkavo_entitlements` | A list with one value: `https://arkavo.net/attr/log-reader/value/` and `sub` |

There's no account ID, handle or key, because each would link one month to another. So a stolen token works until it expires.

### Rules for a verifier

- Check the signature, the content type, `iss`, `aud`, `exp` and `iat` (60 seconds of clock difference), and that the one entitlement names `sub`. `activity_token::verify` in this repository is the reference.
- Refuse any other token on these routes, and this token everywhere else.
- Keep request logs only briefly. Tokens asked for together share `iat` and arrive from one IP address, which could link their months.

## Backups

Backups of the `credentials` table hold the secrets too. A deployment that makes them must keep them for at most 35 days. After restoring one, and before serving requests, it must delete again every account whose handle is marked `retired_at` in `handles`. Never restore `handles` from the same backup, or that record is lost.
