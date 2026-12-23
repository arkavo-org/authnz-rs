# Moderators' phones for report alerts

Since 0.59.0. When a viewer reports a recording, the moderation service
sends a neutral push to the app of every moderator. The phones register
here, at identity, because identity owns the moderator role
([moderator-role.md](moderator-role.md)) and account deletion: a phone is
listed only while its account holds the role, so a removed role or a
deleted account stops its alerts at once.

Order of adoption: identity, then the moderation service, then the app.

## The app: register and sign out

Both take the person's passkey session token in `X-Auth-Token`: a passkey
sign-in token or its renewal (`POST /session/refresh`). Never a DeviceCheck
token or a service token.

### `PUT /me/moderator-push`

```json
{ "apns_token": "<lowercase hex, 64–200 characters>", "environment": "production" }
```

Registers this phone. Accepted only while the account holds the moderator
role, read from the account at that moment, not from the token's
`arkavo_roles`. Send it after each sign-in and renewal whose token carries
`moderator`, and when APNs gives the app a new token.

- Re-sending a registered token refreshes it.
- A token registered by another account moves to this one: a phone has one
  token per install, and the account signed in last holds it.
- An account has at most 5 phones. A sixth replaces its oldest.

| Status | Body | Meaning |
|---|---|---|
| 204 | none | Registered. |
| 400 | `{"error":"invalid_request"}` | Not this JSON object (unknown members refused). |
| 400 | `{"error":"invalid_push"}` | The token is not lowercase hex of 64–200 characters, or `environment` is not `production`. |
| 401 | `{"error":"unauthorized"}` | No token, a bad one, or a deleted account. |
| 403 | `{"error":"not_moderator"}` | The account does not hold the role. |
| 503 | `{"error":"moderator_push_full"}` | 500 phones are registered in all; nothing was added. An operator problem. |
| 500 | `{"error":"server_error"}` | Retry. |

### `DELETE /me/moderator-push`

```json
{ "apns_token": "<the phone's token>" }
```

On sign-out, before the session ends. Any live account, with or without the
role. Removes that token if this account registered it. 204 whether or not
it did; 400, 401 and 500 as above.

## The moderation service: read and prune

A service CWT (`client_credentials`) in `X-Auth-Token`, of a client on
`MODERATOR_PUSH_CLIENT_IDS`. No or a bad token: 401
`{"error":"unauthorized"}`. Another client or a person: 403
`{"error":"forbidden"}`. Neither route is rate-limited.

### `GET /moderators/push`

```json
{ "devices": [ { "apns_token": "…", "environment": "production" } ] }
```

200, `Cache-Control: no-store`. Every phone of every account that holds the
role at this read and is not deleted. No account ids. No phone registered
is 200 with `"devices": []`, never 404. A 500 `{"error":"server_error"}`
means identity could not answer: retry, and never read it as "no
moderators". Read it at each report; do not keep it.

### `DELETE /moderators/push`

```json
{ "apns_token": "<the token APNs reported>" }
```

APNs answered that the token is unregistered (410, or 400
`BadDeviceToken`). Removes exactly that token, wherever it is registered,
so a newer token of the same phone stays. 204 whether or not it was there;
400 `invalid_request` / `invalid_push`.

## Removal

- **The role removed** (`DELETE /admin/users/:id/moderator`): its phones are
  no longer listed from that moment, and identity erases them.
- **The account deleted:** no longer listed from the deletion request on;
  the deletion sweep erases them within 5 minutes
  ([account-deletion.md](account-deletion.md)).
- **Sign-out:** the app's `DELETE /me/moderator-push`.
- **A dead token:** the service's `DELETE /moderators/push`.

There is no expiry: a phone stays registered until one of these.

## Privacy

Identity never logs an APNs token, only a hash prefix of it. The list
names no account, but whoever holds it can tell how many phones moderate.
The push itself carries nothing about the report.
