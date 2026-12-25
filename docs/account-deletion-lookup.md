# Looking up a deleted account

How a service outside identity learns that an account is deleted: it reads the
account's row in identity's credentials table. There is no API for it, by
owner decision (#187): "we did this backend job so we didn't need to do an
API. and that is why it was manual". The catalog node's daily deletion job is
the reader today. At each daily run it looks up every account that has stored
files, and erases a deleted account's catalog and recordings in that run.

## The promise

Identity keeps these, and changes them only with the reader's team:

- **The table**: the credentials table (`DYNAMODB_CREDENTIALS_TABLE`, default
  `credentials`). Every item is one account. The key is `user_id` alone: a
  partition key, no sort key.
- **`user_id`** (String): the account id, a bare, lowercase, hyphenated UUID,
  such as `5c1f0e7a-2b8d-4c0f-9a51-3f2b6d8e4a10`. Identity's tokens name the
  account by the same string: `arkavo_account_id`, and `sub` as
  `arkavo:<user_id>`. The passkey credential attestation's `sub` is the bare
  same string. Compare case-sensitively.
- **`deleted_at`** (Number): the deletion time, Unix seconds. **It is present
  exactly when the account is deleted.**
  - The one write that sets it replaces the account's whole row with a
    tombstone, so a deleted account's row always has it.
  - Every other write to the table requires it to be absent, so a live
    account's row never has it.
  - It is final: a deletion is never undone and `deleted_at` never changes.
- **The tombstone is kept forever.** Identity never deletes a row of this
  table, and the table has no time to live.

Nothing else in the row is part of this contract. The tombstone's other
attributes track identity's own cleanup, and an account is deleted whatever
state that cleanup is in.

## The lookup

One `GetItem` per account, keyed by `user_id`, with
`ProjectionExpression: user_id, deleted_at`. An eventually consistent read is
enough: a row never goes from deleted back to live, so a stale read can only
miss a deletion made moments before, and the next run finds it.

| Result | Meaning |
|---|---|
| An item with `deleted_at` | The account is deleted. |
| An item without `deleted_at` | The account is live. |
| No item | No identity account ever had this id, or the row was removed by hand outside identity. Keep the account's data and report it. |
| An error | Nothing is known. Stop before writing anything. |

Only person accounts have a row. A service client (`sub` `client:<id>`) or an
agent (`sub` is the agent's DID; its account is the root user in the claims)
is not a `user_id` and never matches one.

## The reader's grant

The reader's role gets exactly this, and no other access to the table:

- `dynamodb:GetItem` on the table, and no other action: no `Scan`, `Query` or
  index.
- The condition `ForAllValues:StringEquals` on `dynamodb:Attributes`,
  limited to `user_id` and `deleted_at`.
- The condition `StringEquals` on `dynamodb:Select`, set to
  `SPECIFIC_ATTRIBUTES`.

These conditions are the control, not the reader's projection. A `GetItem`
without the projection is then refused, so the role fails closed.

Without these conditions, the role would read every live account's row
(username, handle, passkey credential ids and public keys, entitlements,
roles, sealed secrets). It would also read a tombstone's `deletion_id`, a
bearer secret for the deletion's status route, and the deleted username,
which is kept until identity's cleanup completes.

The lookup reveals one thing beyond deletion: whether a UUID is an identity
account. The reader already holds those ids.

## Changing it

Identity's test
`account_tests::the_deletion_jobs_lookup_reads_two_attributes` performs this
lookup against a live, deleted and unknown account. A rename or a type
change fails identity's own CI before it reaches a reader.
