<!-- Guidance for .github/workflows/claude-code-review.yml, read from the base branch. -->

# Review guidance: authnz-rs

CLAUDE.md, "Rules that apply everywhere", lists this service's invariants. Check the change against
each one that it touches; a violation is blocking. The ones most easily missed:

- Every write to a `credentials` row carries `LIVE_ROW`, and every path that trusts a token checks
  that the account is still live.
- "Recent passkey assertion" reads `cwt::passkey_assertion_time`, never `iat` alone.
- Purpose tokens are typed and have their own audience; verifiers refuse typed tokens they do not
  expect.
- Derived-only entitlements are never stored, delegated or emitted where the rules forbid it.
- Identity rows are retired or revoked, never deleted.
- New unauthenticated routes that hold state or sign are rate limited by socket address.
- Tokens, session ids and activity pseudonyms are never logged.

Also check lost replies and retries: a client that repeats a request must not be locked out or
create a second account.
