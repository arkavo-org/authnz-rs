---
paths:
  - "src/activity.rs"
  - "src/activity_tests.rs"
  - "src/activity_token.rs"
  - "src/db/activity.rs"
---

# Activity-log pseudonyms (#172)

- Contract: [docs/activity-pseudonyms.md](docs/activity-pseudonyms.md). Design
  and owner decisions (2026-12-04):
  `docs/superpowers/specs/2026-12-04-activity-pseudonyms-design.md`.
- One random secret per account, sealed with the Patreon KMS sealer in the
  `activity_secret` map on its `credentials` row. Created on first use and
  **never replaced**: a new secret would orphan the account's log entries.
  The deletion tombstone replaces the row, which deletes it at once.
- **Never log the secret or a pseudonym**, and never put an account ID in an
  activity token. A pseudonym beside an account is the link that deleting
  the account must erase.
- `POST /activity/owner` (`ACTIVITY_OWNER_CLIENT_IDS`) answers for the
  current month only, so a leaked service credential cannot recover past
  ones.
- `POST /activity/tokens` (`ACTIVITY_TOKEN_AUDIENCES`; passkey auth CWT)
  mints one token per month, 1 to 12 months, none in the future. **Never put
  in one anything that is the same in two months' tokens** beyond `iss`,
  `aud` and the shared time: no account ID, handle or `cnf`. The audit line
  has the account and the audience only.
- The month goes into the HMAC, so it has one spelling (`is_month`).
- The whole `https://arkavo.net/attr/log-reader/` attribute is derived-only.
  How auditors get `audit-` values is undecided; open it only with that.
