"""Tests for scripts/publishing-approval.py, against a stub server.

    python3 -I scripts/test_publishing_approval.py

The stub answers the sign-in, the handle lookup, the view, the PUT and the
DELETE, and keeps a current record and a history like the server. Each test
sets how it behaves: whether it honours `days`, how it answers a change
(normally, with a 500, a body that is not JSON, or by closing the
connection), whether the change is stored, when, and with what clock.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("approval_tool", os.path.join(HERE, "publishing-approval.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

USER = "6a1d6f3e-0000-4000-8000-000000000001"
HANDLE = "someone.example"


class State:
    """What the stub stores and how it behaves; reset for each test."""

    def reset(self):
        self.current: dict | None = None
        self.history: list = []
        self.unreadable = False
        self.history_unreadable = 0
        self.puts: list = []
        self.deletes: list = []
        self.honour_days = True
        # How a PUT or DELETE answers: "ok", "500", "nonjson" or "drop".
        self.answer = "ok"
        # Whether the change is stored: "now", "never", or "later" (after
        # the next GET has been answered, as a slow write would).
        self.store = "now"
        self.pending = None
        # Seconds the server's clock is behind the tool's.
        self.skew = 0
        # Another client replaces the stored approval before the next read.
        self.replaced_by_other = False
        # GETs after a change answer 500.
        self.get_fails_after_change = False
        self.changed = False


S = State()


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, status: int, body) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def view(self) -> dict:
        now = int(time.time()) - S.skew
        rec = S.current
        held = (
            not S.unreadable
            and bool(rec)
            and rec.get("removed_at") is None
            and (rec.get("expires_at") is None or now < rec["expires_at"])
        )
        v = {"user_id": USER, "handle": HANDLE, "approved": held, "history": list(S.history),
             "sources": {"approval": held}, "suspended": False, "publishing": held}
        if S.unreadable:
            v["record_unreadable"] = True
        elif rec:
            v["record"] = rec
        if S.history_unreadable:
            v["history_unreadable"] = S.history_unreadable
        return v

    def archive(self, new) -> None:
        if S.unreadable:
            S.history_unreadable += 1
            S.unreadable = False
        elif S.current:
            S.history.append(S.current)
        S.current = new

    def answer_change(self, status: int) -> None:
        S.changed = True
        if S.answer == "drop":
            self.close_connection = True
            return
        if S.answer == "500":
            self.send_json(500, {"error": "internal"})
            return
        if S.answer == "nonjson":
            raw = b"<html>proxy</html>"
            self.send_response(status)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_json(status, self.view())

    def apply(self, change) -> None:
        if S.store == "now":
            change()
        elif S.store == "later":
            S.pending = change

    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        self.send_json(200, {"access_token": "stub-token"})

    def do_GET(self):
        if self.path == f"/admin/handles/{HANDLE}":
            self.send_json(200, {"handle": HANDLE, "user_id": USER})
            return
        if S.replaced_by_other and S.changed:
            now = int(time.time()) - S.skew
            self.archive({"handle": HANDLE, "reason": "OTHER-1", "adult_confirmed": True,
                          "granted_by": "client:someone-else", "granted_at": now})
            S.replaced_by_other = False
        if S.get_fails_after_change and S.changed:
            self.send_json(500, {"error": "internal"})
        else:
            self.send_json(200, self.view())
        if S.pending:
            change, S.pending = S.pending, None
            change()

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        S.puts.append(body)
        now = int(time.time()) - S.skew
        rec = {"handle": HANDLE, "reason": body["reason"], "adult_confirmed": True,
               "granted_by": "client:stub", "granted_at": now}
        if S.honour_days and "days" in body:
            rec["expires_at"] = now + body["days"] * 86_400
        self.apply(lambda: self.archive(rec))
        self.answer_change(201)

    def do_DELETE(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        S.deletes.append(body)

        def revoke():
            if S.unreadable:
                S.unreadable, S.current = False, None
                S.history_unreadable += 1
            elif S.current and S.current.get("removed_at") is None:
                S.current = {**S.current, "removed_by": "client:stub",
                             "removed_at": int(time.time()), "removal_reason": body["reason"]}

        self.apply(revoke)
        self.answer_change(200)


class ApprovalToolTest(unittest.TestCase):
    def setUp(self):
        S.reset()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.env = tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False)
        self.env.write(
            f"export OIDC_ISSUER=http://127.0.0.1:{self.server.server_port}\n"
            "export PUBLISHING_APPROVAL_CLIENT_IDS=stub\n"
            "export OIDC_CLIENT_STUB_ID=stub\n"
            "export OIDC_CLIENT_STUB_SECRET=not-a-real-secret\n"
        )
        self.env.close()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        os.unlink(self.env.name)

    def run_tool(self, *args, answers=(HANDLE, "yes")):
        out, err = io.StringIO(), io.StringIO()
        argv = ["publishing-approval.py", *args, "--env-file", self.env.name]
        with mock.patch("sys.argv", argv), mock.patch("sys.stdin.isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=list(answers)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main()
        return code, out.getvalue(), err.getvalue()

    def approve(self, *extra, ticket="QA-1"):
        return self.run_tool("approve", HANDLE, "--ticket", ticket, *extra)

    def revoke(self, ticket="QA-9"):
        return self.run_tool("revoke", HANDLE, "--ticket", ticket, answers=(HANDLE,))

    def lapsed(self) -> dict:
        now = int(time.time())
        return {"handle": HANDLE, "reason": "QA-1", "adult_confirmed": True,
                "granted_by": "client:stub", "granted_at": now - 100 * 86_400,
                "expires_at": now - 86_400}

    # The answer as given.

    def test_a_term_the_server_stores_succeeds(self):
        code, out, err = self.approve("--days", "90")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(S.puts[-1]["days"], 90)
        self.assertIn("in about 90 days", out)

    def test_a_term_the_server_ignores_is_an_error(self):
        S.honour_days = False
        code, out, err = self.approve("--days", "90")
        self.assertEqual(code, 3, out + err)
        self.assertIn("NO END DATE", err)

    def test_the_revoke_to_run_is_the_full_command_quoted(self):
        S.honour_days = False
        code, out, err = self.approve("--days", "90", ticket="#12")
        self.assertEqual(code, 3, out + err)
        line = next(l.strip() for l in err.splitlines() if " revoke " in l)
        self.assertIn("--ticket '#12'", line)
        self.assertIn(f"--env-file {self.env.name}", line)
        self.assertIn(f"--base-url http://127.0.0.1:{self.server.server_port}", line)
        self.assertIn("--client stub", line)

    def test_removing_an_end_says_so_and_sends_no_end(self):
        now = int(time.time())
        S.current = {"handle": HANDLE, "reason": "QA-1", "adult_confirmed": True,
                     "granted_by": "client:stub", "granted_at": now,
                     "expires_at": now + 90 * 86_400}
        code, out, err = self.approve(ticket="QA-2")
        self.assertEqual(code, 0, out + err)
        self.assertIn("REMOVES its end date", out)
        self.assertIs(S.puts[-1].get("no_end"), True)
        self.assertNotIn("days", S.puts[-1])

    def test_a_plain_approval_sends_neither_field(self):
        code, out, err = self.approve(ticket="QA-3")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(set(S.puts[-1]), {"handle", "reason", "adult_confirmed"})

    def test_an_approval_over_an_unreadable_record_says_it_has_no_end(self):
        S.current, S.unreadable = self.lapsed(), True
        code, out, err = self.approve(ticket="QA-2")
        self.assertEqual(code, 0, out + err)
        self.assertIs(S.puts[-1].get("no_end"), True)

    # Recovery after an approval's answer is unclear.

    def test_an_error_after_storing_is_checked_by_reading_again(self):
        for answer in ("500", "drop", "nonjson"):
            with self.subTest(answer=answer):
                S.reset()
                S.answer, S.honour_days = answer, False
                code, out, err = self.approve("--days", "90")
                self.assertEqual(code, 3, out + err)
                self.assertIn("NO END DATE", err)
                S.reset()
                S.answer = answer
                code, out, err = self.approve("--days", "90", ticket="QA-2")
                self.assertEqual(code, 0, out + err)
                self.assertIn("but the approval was stored", err)

    def test_the_servers_clock_does_not_decide_what_is_ours(self):
        S.answer, S.honour_days, S.skew = "500", False, 60
        code, out, err = self.approve("--days", "90")
        self.assertEqual(code, 3, out + err)
        self.assertIn("NO END DATE", err)

    def test_ours_is_found_after_another_client_replaced_it(self):
        S.answer, S.honour_days, S.replaced_by_other = "500", False, True
        code, out, err = self.approve("--days", "90")
        self.assertEqual(code, 3, out + err)
        self.assertIn("NO END DATE", err)

    def test_a_change_stored_after_the_read_is_unknown_never_unchanged(self):
        S.answer, S.store = "drop", "later"
        code, out, err = self.approve("--days", "90")
        self.assertEqual(code, 4, out + err)
        self.assertNotIn("Nothing changed", out + err)
        self.assertIn("show", err)
        self.assertEqual(len(S.history) + (1 if S.current else 0), 1, "stored after the read")

    def test_a_record_of_another_client_is_not_ours(self):
        S.answer, S.store, S.replaced_by_other = "500", "never", True
        code, out, err = self.approve("--days", "90")
        self.assertEqual(code, 4, out + err)

    def test_an_earlier_record_with_the_same_ticket_is_not_ours(self):
        now = int(time.time())
        S.current = {"handle": HANDLE, "reason": "QA-1", "adult_confirmed": True,
                     "granted_by": "client:stub", "granted_at": now, "expires_at": now + 86_400}
        S.answer, S.store = "500", "never"
        code, out, err = self.approve("--days", "90")
        self.assertEqual(code, 4, out + err)

    def test_an_account_that_cannot_be_read_again_is_unknown(self):
        S.answer, S.get_fails_after_change = "500", True
        code, out, err = self.approve("--days", "90")
        self.assertEqual(code, 4, out + err)
        self.assertIn("outcome is unknown", err)

    def test_a_refusal_is_final(self):
        # A 4xx wrote nothing: reported as it is, without reading again.
        with mock.patch.object(tool.Api, "call", side_effect=[
            (200, {"handle": HANDLE, "user_id": USER}),
            (200, {"user_id": USER, "handle": HANDLE, "approved": False, "history": []}),
            (409, {"error": "changed_concurrently", "message": "retry"}),
        ]):
            with self.assertRaises(SystemExit) as e:
                self.approve("--days", "90")
        self.assertIn("409", str(e.exception))

    # Revocation.

    def test_a_lapsed_approval_is_revoked(self):
        S.current = self.lapsed()
        code, out, err = self.revoke()
        self.assertEqual(code, 0, out + err)
        self.assertEqual(S.deletes, [{"reason": "QA-9"}])
        self.assertIn("grants nothing", out)
        self.assertEqual(S.current["removal_reason"], "QA-9")

    def test_an_unreadable_record_is_revoked(self):
        S.current, S.unreadable = self.lapsed(), True
        code, out, err = self.revoke()
        self.assertEqual(code, 0, out + err)
        self.assertEqual(S.deletes, [{"reason": "QA-9"}])
        self.assertIn("cannot be read", out)

    def test_a_revoked_approval_is_left(self):
        S.current = {**self.lapsed(), "removed_at": 1, "removed_by": "x", "removal_reason": "R"}
        code, out, err = self.revoke()
        self.assertEqual(code, 0, out + err)
        self.assertEqual(S.deletes, [])

    def test_an_error_on_revoke_is_checked_by_reading_again(self):
        for answer in ("500", "drop", "nonjson"):
            with self.subTest(answer=answer):
                S.reset()
                S.current, S.answer = self.lapsed(), answer
                code, out, err = self.revoke()
                self.assertEqual(code, 0, out + err)
                self.assertIn("but the approval is revoked", err)
                S.reset()
                S.current, S.unreadable, S.answer = self.lapsed(), True, answer
                code, out, err = self.revoke()
                self.assertEqual(code, 0, out + err)

    def test_a_revocation_that_did_not_happen_is_not_reported_done(self):
        for store in ("never", "later"):
            with self.subTest(store=store):
                S.reset()
                S.current, S.answer, S.store = self.lapsed(), "500", store
                code, out, err = self.revoke()
                self.assertEqual(code, 4, out + err)
                self.assertNotIn("is revoked", err)
                S.reset()
                S.current, S.unreadable, S.answer, S.store = self.lapsed(), True, "500", store
                code, out, err = self.revoke()
                self.assertEqual(code, 4, out + err)

    def test_another_approval_archiving_an_unreadable_record_is_not_a_revocation(self):
        # The DELETE fails and stores nothing; meanwhile another client's
        # approval archives the unreadable record and stands in its place.
        S.current, S.unreadable = self.lapsed(), True
        S.answer, S.store, S.replaced_by_other = "500", "never", True
        code, out, err = self.revoke()
        self.assertEqual(code, 4, out + err)
        self.assertNotIn("is revoked", err)
        self.assertEqual(S.history_unreadable, 1, "archived by the other approval")

    def test_a_revocation_that_cannot_be_checked_is_unknown(self):
        S.current, S.answer, S.get_fails_after_change = self.lapsed(), "drop", True
        code, out, err = self.revoke()
        self.assertEqual(code, 4, out + err)
        self.assertIn("outcome is unknown", err)

    # Pure rules.

    def test_mismatch_rules(self):
        now = 1_800_000_000
        rec = {"granted_at": now, "expires_at": now + 90 * 86_400}
        self.assertIsNone(tool.approval_mismatch(201, {"record": rec}, 90))
        self.assertIsNotNone(tool.approval_mismatch(200, {"record": rec}, 90))
        self.assertIsNotNone(tool.approval_mismatch(201, {"record": rec}, 30))
        self.assertIsNotNone(tool.approval_mismatch(201, {"record": {"granted_at": now}}, 90))
        self.assertIsNone(tool.approval_mismatch(201, {"record": {"granted_at": now}}, None))
        self.assertIsNotNone(tool.approval_mismatch(201, {"record": rec}, None))

    def test_days_left_round_to_the_nearest_day(self):
        now = int(time.time())
        self.assertIn("in about 90 days", tool.term({"expires_at": now + 90 * 86_400 - 5}, now))
        self.assertIn("in less than a day", tool.term({"expires_at": now + 3_600}, now))
        self.assertTrue(tool.term({}, now).startswith("has no end date"))


if __name__ == "__main__":
    unittest.main()
