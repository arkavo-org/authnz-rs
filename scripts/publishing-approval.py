#!/usr/bin/env python3
"""Approve, revoke or show an account's publishing approval, by handle.

Run on the identity host, where the server's env file is readable:

    python3 scripts/publishing-approval.py show    <handle>
    python3 scripts/publishing-approval.py approve <handle> --ticket SUP-123 [--days 90]
    python3 scripts/publishing-approval.py revoke  <handle> --ticket SUP-124

`<handle>` is the account's full, permanent handle, never its username.
`--ticket` is the support ticket reference stored as the reason: 1 to 64
letters, digits or `. _ : # / -`. Never an email address or a sentence.

`--days N` (1 to 366) gives the approval an end N days from now: it stops
granting by itself then, with nothing to run. Without it the approval holds
until revoked. Approving again with `--days` before the end replaces the
term with a new one starting now; after the end it approves afresh. Either
way the earlier record is kept in the history. Approving without `--days`
over an approval in force that has an end removes the end: the tool says so
before asking, and sends `no_end` so the server knows it is meant.

After an approval the tool checks the server's answer: with `--days` the
stored record must end exactly N days after it was granted. If it does not
(a server from before end dates ignores `--days` and stores an approval
with no end), the tool says so, prints the full `revoke` command to run and
exits with status 3. When the answer is an error or never comes, it reads
the account again and checks what was stored; if it cannot tell, it says
to run `show` and exits with status 4.

`revoke` revokes any record not yet revoked: one in force, one that lapsed
(it grants nothing, but the record then says who closed it), and one the
server cannot read, which it clears. Before rolling the server back below
0.70.0, revoke every approval with a term, lapsed ones included.

Each command signs in as an approving OIDC client (client_credentials),
resolves the handle through `GET /admin/handles/:handle`, and shows what it
found: handle, account id, the approval and its history, every source of
the publishing entitlement, the suspension and what a token minted now
carries. `approve` and `revoke` then ask for confirmation in the terminal
(type the handle; for an approval, also confirm the person is 18 or older)
before they change anything.

The client is the first id on PUBLISHING_APPROVAL_CLIENT_IDS in the env
file, or `--client`. Its secret is read from that file's
OIDC_CLIENT_<TAG>_SECRET and sent in a request body, never on argv. Neither
the secret nor the token is ever printed. The server is OIDC_ISSUER from the
env file, or `--base-url`.

With no --env-file and no AUTHNZ_ENV_FILE, the first readable candidate wins:

    /etc/authnz-rs/production.env
    <repo>/production/start.sh
"""

from __future__ import annotations

import argparse
import datetime
import http.client
import json
import os
import re
import shlex
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ENV_FILE_CANDIDATES = (
    "/etc/authnz-rs/production.env",
    os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "production", "start.sh"
    ),
)
TICKET = re.compile(r"^[A-Za-z0-9._:#/-]{1,64}$")
MAX_DAYS = 366
HANDLE = re.compile(r"^[a-z0-9.-]{1,253}$")


def default_env_file() -> str:
    override = os.environ.get("AUTHNZ_ENV_FILE")
    if override:
        return override
    for candidate in ENV_FILE_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return ENV_FILE_CANDIDATES[0]


def load_env_file(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export ") :]
            if "=" not in line:
                continue
            key, _, val = line.partition("=")
            val = val.strip()
            # A trailing comment on an unquoted value.
            if val and val[0] not in ("'", '"') and " #" in val:
                val = val.split(" #", 1)[0].rstrip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            out[key.strip()] = val
    return out


def secret_for_client(env: dict[str, str], client_id: str) -> str:
    for key, val in env.items():
        if key.startswith("OIDC_CLIENT_") and key.endswith("_ID") and val == client_id:
            tag = key[len("OIDC_CLIENT_") : -len("_ID")]
            secret = env.get(f"OIDC_CLIENT_{tag}_SECRET", "")
            if not secret:
                raise SystemExit(f"OIDC_CLIENT_{tag}_ID={client_id} but its _SECRET is empty")
            return secret
    raise SystemExit(f"no OIDC_CLIENT_<TAG>_ID={client_id} in the env file")


def request(method: str, url: str, headers: dict[str, str], body: bytes | None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def service_token(base: str, client_id: str, secret: str) -> str:
    body = urllib.parse.urlencode(
        {"grant_type": "client_credentials", "client_id": client_id, "client_secret": secret}
    ).encode()
    status, raw = request(
        "POST",
        f"{base}/oauth/token",
        {"content-type": "application/x-www-form-urlencoded"},
        body,
    )
    try:
        data = json.loads(raw.decode() or "{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        data = {}
    token = data.get("access_token") if isinstance(data, dict) else None
    if status != 200 or not isinstance(token, str) or not token:
        err = data.get("error") if isinstance(data, dict) else None
        raise SystemExit(f"could not sign in as {client_id}: HTTP {status} {err or ''}".rstrip())
    return token


class Api:
    def __init__(self, base: str, token: str):
        self.base = base
        self.token = token

    def call(self, method: str, path: str, payload: dict | None = None):
        headers = {"X-Auth-Token": self.token, "accept": "application/json"}
        body = None
        if payload is not None:
            headers["content-type"] = "application/json"
            body = json.dumps(payload).encode()
        status, raw = request(method, self.base + path, headers, body)
        text = raw.decode("utf-8", "replace")
        try:
            return status, json.loads(text)
        except json.JSONDecodeError:
            return status, text


def fail(what: str, status: int, body) -> None:
    raise SystemExit(f"{what}: HTTP {status} {body if isinstance(body, str) else json.dumps(body)}")


def when(t) -> str:
    if not isinstance(t, int):
        return "?"
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def term(rec: dict, now: int) -> str:
    """The approval's end, as a clause after "The approval"."""
    end = rec.get("expires_at")
    if end is None:
        return "has no end date: it holds until revoked"
    if not isinstance(end, int):
        return "has an end date this tool cannot read"
    if end <= now:
        return f"ended at {when(end)}"
    left = end - now
    if left < 86_400:
        return f"ends at {when(end)}, in less than a day"
    # Rounded to the nearest day, so a term of 90 days reads 90 just after.
    days = (left + 43_200) // 86_400
    return f"ends at {when(end)}, in about {days} day{'s' if days != 1 else ''}"


def record_mismatch(rec, days: int | None) -> str | None:
    """Why a stored approval record is not the one asked for, or None."""
    if not isinstance(rec, dict):
        return "there is no approval record"
    if days is None:
        if rec.get("expires_at") is not None:
            return f"the stored approval has an end date, at {when(rec.get('expires_at'))}"
        return None
    granted, end = rec.get("granted_at"), rec.get("expires_at")
    if end is None:
        return "the stored approval has NO END DATE: the server ignored --days"
    if not isinstance(granted, int) or end != granted + days * 86_400:
        return f"the stored approval ends at {when(end)}, not {days} days after it was granted"
    return None


def approval_mismatch(status: int, view, days: int | None) -> str | None:
    """Why the server's answer to an approval is not what was asked, or None."""
    if not isinstance(view, dict):
        return f"the answer was not an approval view (HTTP {status})"
    if not isinstance(view.get("record"), dict):
        return f"the answer carries no approval record (HTTP {status})"
    if days is not None and status != 201:
        return f"the server answered HTTP {status}, not 201: it did not write an approval with an end"
    return record_mismatch(view.get("record"), days)


def records_of(view) -> list[dict]:
    """Every readable record of a view: the history, then the current one."""
    if not isinstance(view, dict):
        return []
    out = [r for r in (view.get("history") or []) if isinstance(r, dict)]
    if isinstance(view.get("record"), dict):
        out.append(view["record"])
    return out


def record_key(rec: dict) -> tuple:
    """A record's identity, whatever revocation it gained since."""
    return tuple(rec.get(k) for k in ("handle", "reason", "granted_by", "granted_at", "expires_at"))


def new_ours(before, after, client_id: str, ticket: str) -> list[dict]:
    """Records in `after` that were not in `before` and that this client
    wrote with this ticket: the approval this run made, wherever it is now
    (a newer one may have moved it to the history). Never a clock."""
    seen = {record_key(r) for r in records_of(before)}
    return [
        r
        for r in records_of(after)
        if record_key(r) not in seen
        and r.get("granted_by") == f"client:{client_id}"
        and r.get("reason") == ticket
    ]


def revoked_since(before, after) -> bool:
    """Whether what `before` showed as not yet revoked is revoked in `after`."""
    if not isinstance(after, dict):
        return False
    if isinstance(before, dict) and before.get("record_unreadable"):
        # Cleared: gone from the current record, into the history, and no
        # approval in force in its place. Another approval also archives
        # it, so a current record not yet revoked is not this revocation.
        current = after.get("record")
        return (
            not after.get("record_unreadable")
            and (after.get("history_unreadable") or 0) > (before.get("history_unreadable") or 0)
            and (not isinstance(current, dict) or current.get("removed_at") is not None)
        )
    rec = before.get("record") if isinstance(before, dict) else None
    if not isinstance(rec, dict):
        return False
    for r in records_of(after):
        if record_key(r) == record_key(rec):
            return r.get("removed_at") is not None
    return False


def show(view: dict) -> None:
    now = int(time.time())

    print(f"handle:      {view.get('handle')}")
    print(f"account id:  {view.get('user_id')}")
    rec = view.get("record")
    if rec:
        if view.get("approved"):
            status = "APPROVED"
        elif rec.get("removed_at") is not None:
            status = "revoked"
        else:
            status = "lapsed"
        line = (
            f"approval:    {status}"
            f" (ticket {rec.get('reason')}, by {rec.get('granted_by')} at {when(rec.get('granted_at'))}"
            f", 18+ confirmed: {'yes' if rec.get('adult_confirmed') is True else 'no'})"
        )
        print(line)
        if rec.get("removed_at") is None:
            print(f"             it {term(rec, now)}")
        else:
            print(
                f"             revoked by {rec.get('removed_by')} at {when(rec.get('removed_at'))}"
                f" (ticket {rec.get('removal_reason')})"
            )
    elif view.get("record_unreadable"):
        print("approval:    UNREADABLE: a record is stored that the server cannot read")
        print("             it grants nothing; revoke to clear it")
    else:
        print("approval:    none")
    history = view.get("history") or []
    unreadable = view.get("history_unreadable") or 0
    if history or unreadable:
        extra = f", {unreadable} unreadable" if unreadable else ""
        print(f"history:     {len(history)} earlier record(s){extra}")
    sources = view.get("sources") or {}
    shown = ", ".join(
        f"{k}={'unknown' if v is None else ('yes' if v else 'no')}" for k, v in sources.items()
    )
    print(f"sources:     {shown}")
    print(f"suspended:   {'yes' if view.get('suspended') else 'no'}")
    publishing = view.get("publishing")
    print(f"publishing:  {'unknown' if publishing is None else ('yes' if publishing else 'no')}")


def confirm(prompt: str, expected: str) -> bool:
    try:
        answer = input(prompt)
    except EOFError:
        return False
    return answer.strip() == expected


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("show", "approve", "revoke"))
    p.add_argument("handle")
    p.add_argument("--ticket", help="the support ticket reference (approve, revoke)")
    p.add_argument(
        "--days",
        type=int,
        help=f"approve for this many days from now, 1 to {MAX_DAYS} (default: no end date)",
    )
    p.add_argument("--client", help="an approving OIDC client id")
    p.add_argument("--env-file", default=None)
    p.add_argument("--base-url", help="the identity server (default: OIDC_ISSUER)")
    args = p.parse_args()

    handle = args.handle.strip().lower()
    if not HANDLE.match(handle) or "." not in handle:
        raise SystemExit("give the account's full handle (name.domain), not a username")
    if args.command != "show":
        if not args.ticket or not TICKET.match(args.ticket):
            raise SystemExit(
                "--ticket must be a ticket reference: 1 to 64 letters, digits or . _ : # / -"
            )
        if not sys.stdin.isatty():
            raise SystemExit(f"{args.command} asks for confirmation: run it in a terminal")
    if args.days is not None:
        if args.command != "approve":
            raise SystemExit("--days goes with approve only")
        if not 1 <= args.days <= MAX_DAYS:
            raise SystemExit(f"--days must be 1 to {MAX_DAYS}")

    env_file = args.env_file or default_env_file()
    if not os.path.isfile(env_file):
        raise SystemExit(f"env file not found: {env_file} (override with --env-file)")
    env = load_env_file(env_file)
    client_id = args.client or next(
        (c.strip() for c in env.get("PUBLISHING_APPROVAL_CLIENT_IDS", "").split(",") if c.strip()),
        None,
    )
    if not client_id:
        raise SystemExit("no PUBLISHING_APPROVAL_CLIENT_IDS in the env file and no --client")
    base = (args.base_url or env.get("OIDC_ISSUER", "")).rstrip("/")
    if not base.startswith("https://") and not base.startswith("http://127.0.0.1"):
        raise SystemExit("no https OIDC_ISSUER in the env file and no --base-url")

    secret = secret_for_client(env, client_id)
    token = service_token(base, client_id, secret)
    del secret
    api = Api(base, token)

    status, owner = api.call("GET", f"/admin/handles/{urllib.parse.quote(handle, safe='')}")
    if status == 404:
        raise SystemExit(f"no account holds the handle {handle}")
    if status != 200 or not isinstance(owner, dict):
        fail("handle lookup", status, owner)
    user_id = owner["user_id"]
    path = f"/admin/users/{user_id}/publishing-approval"
    status, view = api.call("GET", path)
    if status != 200 or not isinstance(view, dict):
        fail("approval lookup", status, view)
    show(view)
    if str(view.get("handle", "")).lower() != handle:
        raise SystemExit(f"the account's handle is {view.get('handle')}, not {handle}: stopping")
    if args.command == "show":
        return 0

    def command(name: str) -> str:
        """The full command for `name` on this account, quoted for a shell."""
        argv = ["python3", sys.argv[0], name, handle]
        if name != "show":
            argv += ["--ticket", args.ticket]
        argv += ["--client", client_id, "--env-file", env_file, "--base-url", base]
        return shlex.join(argv)

    def uncertain(what: str, detail: str) -> int:
        print(f"ERROR: {what}: {detail}.", file=sys.stderr)
        print(
            "The outcome is unknown. Check the account before doing anything else:\n"
            f"    {command('show')}",
            file=sys.stderr,
        )
        return 4

    def send(method: str, body: dict):
        """The answer, or None when none came (the connection failed)."""
        try:
            return api.call(method, path, body)
        except (OSError, http.client.HTTPException) as e:
            print(f"warning: no answer from the server ({type(e).__name__})", file=sys.stderr)
            return None

    def reread():
        try:
            status, again = api.call("GET", path)
        except (OSError, http.client.HTTPException):
            return None
        return again if status == 200 and isinstance(again, dict) else None

    print()
    if args.command == "approve":
        rec = view.get("record") or {}
        held = bool(view.get("approved"))
        unreadable = bool(view.get("record_unreadable"))
        if held and args.days is None and rec.get("expires_at") is None:
            print("already approved with no end date: nothing to do")
            return 0
        removes_end = args.days is None and (
            unreadable or (held and rec.get("expires_at") is not None)
        )
        if args.days is None:
            what = "with no end date"
        else:
            end = int(time.time()) + args.days * 86_400
            what = f"for {args.days} day{'s' if args.days != 1 else ''}, until {when(end)}"
        if held:
            print(f"The current approval {term(rec, int(time.time()))}.")
            print(f"Approving replaces it with a new one {what}, starting now.")
            if removes_end:
                print("That REMOVES its end date: it will hold until revoked.")
        elif unreadable:
            print(f"The stored record cannot be read. Approving replaces it with one {what}.")
        if not confirm(f"Approve {handle} to publish {what}? Type the handle to confirm: ", handle):
            print("not confirmed: nothing changed")
            return 1
        if not confirm("Has the person confirmed they are 18 or older? Type yes: ", "yes"):
            print("not confirmed: nothing changed")
            return 1
        body = {"handle": handle, "reason": args.ticket, "adult_confirmed": True}
        if args.days is not None:
            body["days"] = args.days
        if removes_end:
            body["no_end"] = True
        before = view
        answer = send("PUT", body)
        if answer is not None and answer[0] in (200, 201) and isinstance(answer[1], dict):
            status, view = answer
            wrong = approval_mismatch(status, view, args.days)
        else:
            # A refusal is final: nothing was written. Anything else (a
            # server error, no answer, an answer that is not a view) may have
            # stored the approval, now or later: read the account again and
            # look for this run's record.
            if answer is not None and 400 <= answer[0] < 500:
                fail("approval", *answer)
            got = "no answer" if answer is None else f"HTTP {answer[0]} without a view"
            view = reread()
            if view is None:
                return uncertain("approval", f"{got}, and the account could not be read again")
            ours = new_ours(before, view, client_id, args.ticket)
            if not ours:
                print()
                show(view)
                return uncertain(
                    "approval",
                    f"{got}, and this approval is not stored yet: the request may still be applied",
                )
            print(f"warning: the server gave {got}, but the approval was stored", file=sys.stderr)
            wrong = record_mismatch(ours[-1], args.days)
        if wrong:
            print()
            show(view)
            print()
            print(f"ERROR: {wrong}.", file=sys.stderr)
            print(
                "The approval is NOT what you asked for. Revoke it now:\n"
                f"    {command('revoke')}\n"
                "then check the server's version before approving again.",
                file=sys.stderr,
            )
            return 3
    else:
        rec = view.get("record") or {}
        unreadable = bool(view.get("record_unreadable"))
        if not unreadable and (not rec or rec.get("removed_at") is not None):
            print("no approval that is not yet revoked: nothing to revoke")
            return 0
        if unreadable:
            print("The stored record cannot be read: revoking clears it.")
        elif not view.get("approved"):
            print(f"The approval {term(rec, int(time.time()))} and grants nothing;")
            print("revoking records who closed it.")
        if not confirm(f"Revoke {handle}'s approval? Type the handle to confirm: ", handle):
            print("not confirmed: nothing changed")
            return 1
        before = view
        answer = send("DELETE", {"reason": args.ticket})
        if answer is not None and answer[0] == 200 and isinstance(answer[1], dict):
            view = answer[1]
        else:
            if answer is not None and 400 <= answer[0] < 500:
                fail("revocation", *answer)
            got = "no answer" if answer is None else f"HTTP {answer[0]} without a view"
            view = reread()
            if view is None:
                return uncertain("revocation", f"{got}, and the account could not be read again")
            if not revoked_since(before, view):
                print()
                show(view)
                print(f"ERROR: the revocation is not stored yet ({got}). Check, then run it again:", file=sys.stderr)
                print(f"    {command('show')}\n    {command('revoke')}", file=sys.stderr)
                return 4
            print(f"warning: the server gave {got}, but the approval is revoked", file=sys.stderr)
    print()
    show(view)
    print()
    print("Tokens already issued keep their entitlement until they expire (at most about an hour).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
