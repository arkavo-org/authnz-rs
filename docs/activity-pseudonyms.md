# Activity-log pseudonyms (`POST /activity/owner`)

**Draft:** not yet agreed with the activity and platform teams.

authnz-rs#172. Who may read an [activity log](https://github.com/arkavo-org/activity) entry is written in its policy, which anyone holding the entry can read. So the policy names a pseudonym that changes every calendar month (UTC), never the account. Deleting the account deletes the link to all of them.

The tokens people read their own activity with aren't built yet. Their design is in [the #172 spec](superpowers/specs/2026-12-04-activity-pseudonyms-design.md).

## The pseudonym

Each account has a random 32-byte secret that never leaves identity. Its pseudonym for a month is `owner-` and the first 16 bytes, in lowercase hex, of:

```
HMAC-SHA384(secret, "arkavo-log-reader-v1\n" + month)     month as YYYY-MM
```

| Secret | Month | Attribute value |
|---|---|---|
| 32 `0x01` bytes | `2026-12` | `https://arkavo.net/attr/log-reader/value/owner-3af1029a32ed1ce5bcff543ab88c7631` |
| 32 `0x01` bytes | `2027-01` | `https://arkavo.net/attr/log-reader/value/owner-edd9f8aac5ae5776334f56f9b7a16397` |

## Request

When a KAS releases a key, it logs that for the content's owner. It asks identity for the owner's pseudonym:

```
POST /activity/owner
X-Auth-Token: <service token>

{ "account": "<account uuid>" }
```

The service token comes from `client_credentials`, and its client must be in `ACTIVITY_OWNER_CLIENT_IDS`. Only the current month can be asked for.

## Responses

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

## Rules for a KAS

- **Keep the answer in memory only, and only until `expires_at`** (an hour, or the end of the month if that's sooner). Never log it or write it to disk: next to an account ID, it's the link that deleting the account must erase.
- **The entry's time must be in `month`.** If the month has changed, ask again.
- **On 404, use a random `owner-` value.** Then nobody can read the entry as its owner.
- **If identity can't be reached** and there's no answer in memory, don't release the key.

## Backups

Backups of the `credentials` table hold the secrets too. A deployment that makes them must keep them for at most 35 days. After restoring one, and before serving requests, it must delete again every account whose handle is marked `retired_at` in `handles`. Never restore `handles` from the same backup, or that record is lost.
