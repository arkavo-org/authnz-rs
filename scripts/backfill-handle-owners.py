#!/usr/bin/env python3
"""Record the owner on handle rows written before rows recorded one.

Before 0.6.0 a `handles` row held only `handle` and `did`. Identity trusts a
handle only through a row that names its account (`user_id`), so for such an
account:

- before 0.67.1, deleting it left the row as it was: only a row the account
  held was retired, so the row kept its `did`, and the public ATProto
  `resolveHandle`, which reads `did` alone, kept answering it. Since 0.67.1
  deletion claims such a row itself when its `did` is the account's; this
  records the owner ahead of any deletion;
- its sign-in cannot repair the row (`put_handle` refuses a row that names
  no owner);
- `GET /handles/<label>/did.json` and a DID's name path answer 404. Owning
  the row fixes those only for an account with a did:webvh log (the dry run
  counts them); an account with only a did:key stays 404.

This sets `user_id` on such a row only when all of these hold:

- the row is not retired and has a `did`;
- exactly one live account (`credentials` row without `deleted_at`) has that
  handle as its own: its stored `handle`, or `<username>.arkavo.social` for
  a row that predates the stored attribute;
- that account's `did` is the row's `did`;
- the account has a passkey (or --include-without-passkey).

A row no live account has is never filled. It may be a seed or the row of an
account deleted before 0.67.1, and it still answers resolveHandle; the dry
run counts these rows so an operator can look at them by name.

Each write is one transaction: the handle row must still name no owner, be
unretired and hold that DID, and the account row must still be live with
that DID. Anything else is skipped and counted, never overwritten.

Dry run by default: it reads with strongly consistent scans and writes
nothing. --apply writes. Idempotent: a filled row counts as already owned
the next time. Prints counts only, never a handle, name, id or DID.

    python3 scripts/backfill-handle-owners.py            # dry run
    python3 scripts/backfill-handle-owners.py --apply

Tables: DYNAMODB_CREDENTIALS_TABLE and DYNAMODB_HANDLES_TABLE, as the server
reads them (unprefixed defaults). AWS_ENDPOINT_URL_DYNAMODB points it at
DynamoDB Local. Needs the aws CLI.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import subprocess
import sys

SUFFIX = ".arkavo.social"
DID_PATH_PREFIX = "identity.arkavo.net:dids:"


def aws(*args: str) -> dict:
    proc = subprocess.run(
        ["aws", "dynamodb", *args, "--output", "json"],
        capture_output=True,
        text=True,
        env={**os.environ, "AWS_PAGER": ""},
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip())
    return json.loads(proc.stdout) if proc.stdout.strip() else {}


def scan(table: str, attrs: list[str]) -> list[dict]:
    names = {f"#a{i}": a for i, a in enumerate(attrs)}
    items, start = [], None
    while True:
        args = [
            "scan",
            "--table-name", table,
            "--consistent-read",
            "--projection-expression", ", ".join(names),
            "--expression-attribute-names", json.dumps(names),
        ]
        if start:
            args += ["--exclusive-start-key", json.dumps(start)]
        out = aws(*args)
        items += out.get("Items", [])
        start = out.get("LastEvaluatedKey")
        if not start:
            return items


def text(item: dict, key: str) -> str | None:
    value = item.get(key, {})
    return value.get("S") if isinstance(value, dict) else None


def account_handle(row: dict) -> str | None:
    """The account's permanent handle, as `UserCredentials::handle` reads it."""
    stored = text(row, "handle")
    if stored:
        return stored.lower()
    username = text(row, "username")
    return f"{username.lower()}{SUFFIX}" if username else None


def latest_state(log: str | None) -> dict | None:
    if not log:
        return None
    lines = [line for line in log.splitlines() if line.strip()]
    try:
        state = json.loads(lines[-1])["state"] if lines else None
    except (ValueError, KeyError, TypeError):
        return None
    return state if isinstance(state, dict) else None


def resolves_after(handle: str, did: str, log: str | None) -> tuple[bool, bool]:
    """Whether the handle document, and the DID's name path, would answer 200
    once the row is owned, by the server's own checks (webvh.rs)."""
    state = latest_state(log)
    if not state or state.get("id") != did or not did.startswith("did:webvh:"):
        return False, False
    aliases = state.get("alsoKnownAs") or []
    alias = f"https://{handle}" in aliases or f"at://{handle}" in aliases
    _, _, location = did[len("did:webvh:"):].partition(":")
    name_path = location.startswith(DID_PATH_PREFIX) and (
        location[len(DID_PATH_PREFIX):] == handle[: -len(SUFFIX)]
    )
    return alias, name_path


def fill(handles: str, creds: str, handle: str, user_id: str, did: str) -> str:
    items = [
        {
            "Update": {
                "TableName": handles,
                "Key": {"handle": {"S": handle}},
                "UpdateExpression": "SET #uid = :uid",
                "ConditionExpression": (
                    "attribute_exists(handle) AND attribute_not_exists(#uid) "
                    "AND attribute_not_exists(retired_at) AND #did = :did"
                ),
                "ExpressionAttributeNames": {"#uid": "user_id", "#did": "did"},
                "ExpressionAttributeValues": {
                    ":uid": {"S": user_id},
                    ":did": {"S": did},
                },
            }
        },
        {
            "ConditionCheck": {
                "TableName": creds,
                "Key": {"user_id": {"S": user_id}},
                "ConditionExpression": (
                    "attribute_exists(user_id) AND attribute_not_exists(deleted_at) "
                    "AND #did = :did"
                ),
                "ExpressionAttributeNames": {"#did": "did"},
                "ExpressionAttributeValues": {":did": {"S": did}},
            }
        },
    ]
    try:
        aws("transact-write-items", "--transact-items", json.dumps(items))
        return "filled"
    except RuntimeError as e:
        if "TransactionCanceledException" in str(e) or "ConditionalCheckFailed" in str(e):
            return "changed since the scan: left alone"
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--apply", action="store_true", help="write; without it nothing is written")
    parser.add_argument(
        "--include-without-passkey",
        action="store_true",
        help="also fill rows of accounts that hold no passkey",
    )
    args = parser.parse_args()
    creds = os.environ.get("DYNAMODB_CREDENTIALS_TABLE", "credentials")
    handles = os.environ.get("DYNAMODB_HANDLES_TABLE", "handles")

    accounts = scan(
        creds,
        ["user_id", "handle", "username", "did", "deleted_at", "credentials", "webvh_log"],
    )
    rows = scan(handles, ["handle", "did", "user_id", "retired_at"])

    live = [a for a in accounts if "deleted_at" not in a]
    claimants = collections.defaultdict(list)
    for account in live:
        handle = account_handle(account)
        if handle:
            claimants[handle].append(account)
    row_by_handle = {text(r, "handle"): r for r in rows}

    rows_seen = collections.Counter()
    skipped = collections.Counter()
    outcome = collections.Counter()
    after = collections.Counter()
    for row in rows:
        handle = text(row, "handle") or ""
        if "retired_at" in row:
            rows_seen["retired"] += 1
            continue
        if text(row, "user_id"):
            rows_seen["owned"] += 1
            continue
        rows_seen["no owner"] += 1
        did = text(row, "did")
        who = claimants.get(handle, [])
        if not did:
            skipped["the row has no DID"] += 1
        elif not who:
            # A seed, or the row of an account deleted before 0.67.1 (the
            # tombstone keeps no DID, so the two can't be told apart here).
            # Either way it still answers resolveHandle: look at these by
            # name and retire them by hand if they should not.
            skipped["no live account has this handle (a seed, or an account deleted before 0.67.1)"] += 1
        elif len(who) > 1:
            skipped["more than one live account has this handle"] += 1
        elif text(who[0], "did") != did:
            skipped["the account's DID is not the row's"] += 1
        elif not who[0].get("credentials", {}).get("L") and not args.include_without_passkey:
            skipped["the account has no passkey"] += 1
        else:
            account = who[0]
            alias, name_path = resolves_after(handle, did, text(account, "webvh_log"))
            after["handle document would answer 200"] += alias
            after["handle document stays 404 (log lacks the alias)"] += not alias
            after["DID name path would answer 200"] += name_path
            if args.apply:
                outcome[fill(handles, creds, handle, text(account, "user_id"), did)] += 1
            else:
                outcome["would fill"] += 1

    conflicts = sum(
        1
        for account in live
        if (h := account_handle(account)) in row_by_handle
        and (owner := text(row_by_handle[h], "user_id"))
        and owner != text(account, "user_id")
    )
    no_row = sum(1 for a in live if account_handle(a) not in row_by_handle)

    print(f"{'apply' if args.apply else 'dry run: nothing written'}")
    print(f"live accounts {len(live)}; handle rows {len(rows)}: "
          + ", ".join(f"{k} {v}" for k, v in sorted(rows_seen.items())))
    for k, v in sorted(outcome.items()):
        print(f"  {k}: {v}")
    for k, v in sorted(skipped.items()):
        print(f"  skipped, {k}: {v}")
    for k, v in sorted(after.items()):
        print(f"  of the rows {'filled' if args.apply else 'to fill'}, {k}: {v}")
    print(f"live accounts whose handle row names another account: {conflicts}")
    print(f"live accounts with no handle row: {no_row}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
