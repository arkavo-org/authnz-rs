---
paths:
  - "src/activity.rs"
  - "src/activity_tests.rs"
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
- The whole `https://arkavo.net/attr/log-reader/` attribute is derived-only.
  How auditors get `audit-` values is undecided; open it only with that.
