"""Tests for scripts/publishing-approval.py, against a stub server.

    python3 -I scripts/test_publishing_approval.py

The stub answers the sign-in, the handle lookup, the view and the PUT. In
one mode it honours `days`, in the other it ignores it (as a server from
before end dates does); the tool must succeed against the first and fail
loudly against the second.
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


class Stub(BaseHTTPRequestHandler):
    honour_days = True
    current: dict | None = None
    unreadable = False
    puts: list = []
    deletes: list = []
    # How the PUT and DELETE answer after storing: "ok", "500" or "drop"
    # (the connection closes without an answer).
    answer_mode = "ok"

    def log_message(self, *_):
        pass

    def answer(self, status: int, body) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def view(self) -> dict:
        now = int(time.time())
        rec = type(self).current
        held = bool(rec) and rec.get("removed_at") is None and (
            rec.get("expires_at") is None or now < rec["expires_at"]
        )
        v = {"user_id": USER, "handle": HANDLE, "approved": held, "history": [],
             "sources": {"approval": held}, "suspended": False, "publishing": held}
        if type(self).unreadable:
            v["record_unreadable"] = True
        elif rec:
            v["record"] = rec
        return v

    def finish_change(self, status: int) -> None:
        mode = type(self).answer_mode
        if mode == "drop":
            self.close_connection = True
            return
        if mode == "500":
            self.answer(500, {"error": "internal"})
            return
        self.answer(status, self.view())

    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        self.answer(200, {"access_token": "stub-token"})

    def do_GET(self):
        if self.path == f"/admin/handles/{HANDLE}":
            self.answer(200, {"handle": HANDLE, "user_id": USER})
        else:
            self.answer(200, self.view())

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        type(self).puts.append(body)
        now = int(time.time())
        rec = {"handle": HANDLE, "reason": body["reason"], "adult_confirmed": True,
               "granted_by": "client:stub", "granted_at": now}
        if type(self).honour_days and "days" in body:
            rec["expires_at"] = now + body["days"] * 86_400
        type(self).current, type(self).unreadable = rec, False
        self.finish_change(201)

    def do_DELETE(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        type(self).deletes.append(body)
        if type(self).unreadable:
            type(self).unreadable, type(self).current = False, None
        elif type(self).current and type(self).current.get("removed_at") is None:
            type(self).current = {**type(self).current, "removed_by": "client:stub",
                                  "removed_at": int(time.time()), "removal_reason": body["reason"]}
        self.finish_change(200)


class ApprovalToolTest(unittest.TestCase):
    def setUp(self):
        Stub.current, Stub.puts, Stub.honour_days = None, [], True
        Stub.deletes, Stub.unreadable, Stub.answer_mode = [], False, "ok"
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

    def test_a_term_the_server_stores_succeeds(self):
        code, out, err = self.run_tool("approve", HANDLE, "--ticket", "QA-1", "--days", "90")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(Stub.puts[-1]["days"], 90)
        self.assertIn("in about 90 days", out)

    def test_a_term_the_server_ignores_is_an_error(self):
        Stub.honour_days = False
        code, out, err = self.run_tool("approve", HANDLE, "--ticket", "QA-1", "--days", "90")
        self.assertEqual(code, 3, out + err)
        self.assertIn("NO END DATE", err)
        self.assertIn("revoke someone.example --ticket QA-1", err)

    def test_removing_an_end_says_so_and_sends_no_end(self):
        now = int(time.time())
        Stub.current = {"handle": HANDLE, "reason": "QA-1", "adult_confirmed": True,
                        "granted_by": "client:stub", "granted_at": now,
                        "expires_at": now + 90 * 86_400}
        code, out, err = self.run_tool("approve", HANDLE, "--ticket", "QA-2")
        self.assertEqual(code, 0, out + err)
        self.assertIn("REMOVES its end date", out)
        self.assertIs(Stub.puts[-1].get("no_end"), True)
        self.assertNotIn("days", Stub.puts[-1])

    def test_a_plain_approval_sends_neither_field(self):
        code, out, err = self.run_tool("approve", HANDLE, "--ticket", "QA-3")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(set(Stub.puts[-1]), {"handle", "reason", "adult_confirmed"})

    def lapsed(self) -> dict:
        now = int(time.time())
        return {"handle": HANDLE, "reason": "QA-1", "adult_confirmed": True,
                "granted_by": "client:stub", "granted_at": now - 100 * 86_400,
                "expires_at": now - 86_400}

    def test_the_revoke_to_run_is_the_full_command_quoted(self):
        Stub.honour_days = False
        code, out, err = self.run_tool("approve", HANDLE, "--ticket", "#12", "--days", "90")
        self.assertEqual(code, 3, out + err)
        line = next(l.strip() for l in err.splitlines() if " revoke " in l)
        self.assertIn("--ticket '#12'", line)
        self.assertIn(f"--env-file {self.env.name}", line)
        self.assertIn(f"--base-url http://127.0.0.1:{self.server.server_port}", line)
        self.assertIn("--client stub", line)

    def test_a_lapsed_approval_is_revoked(self):
        Stub.current = self.lapsed()
        code, out, err = self.run_tool("revoke", HANDLE, "--ticket", "QA-9", answers=(HANDLE,))
        self.assertEqual(code, 0, out + err)
        self.assertEqual(Stub.deletes, [{"reason": "QA-9"}])
        self.assertIn("grants nothing", out)
        self.assertEqual(Stub.current["removal_reason"], "QA-9")

    def test_an_unreadable_record_is_revoked(self):
        Stub.current, Stub.unreadable = self.lapsed(), True
        code, out, err = self.run_tool("revoke", HANDLE, "--ticket", "QA-9", answers=(HANDLE,))
        self.assertEqual(code, 0, out + err)
        self.assertEqual(Stub.deletes, [{"reason": "QA-9"}])
        self.assertIn("cannot be read", out)

    def test_a_revoked_approval_is_left(self):
        Stub.current = {**self.lapsed(), "removed_at": 1, "removed_by": "x", "removal_reason": "R"}
        code, out, err = self.run_tool("revoke", HANDLE, "--ticket", "QA-9", answers=(HANDLE,))
        self.assertEqual(code, 0, out + err)
        self.assertEqual(Stub.deletes, [])

    def test_an_approval_over_an_unreadable_record_says_it_has_no_end(self):
        Stub.current, Stub.unreadable = self.lapsed(), True
        code, out, err = self.run_tool("approve", HANDLE, "--ticket", "QA-2")
        self.assertEqual(code, 0, out + err)
        self.assertIs(Stub.puts[-1].get("no_end"), True)

    def test_an_error_after_storing_is_checked_by_reading_again(self):
        for mode in ("500", "drop"):
            with self.subTest(mode=mode):
                Stub.current, Stub.answer_mode, Stub.honour_days = None, mode, False
                code, out, err = self.run_tool("approve", HANDLE, "--ticket", "QA-1", "--days", "90")
                self.assertEqual(code, 3, out + err)
                self.assertIn("NO END DATE", err)
                Stub.honour_days = True
                code, out, err = self.run_tool("approve", HANDLE, "--ticket", "QA-2", "--days", "90")
                self.assertEqual(code, 0, out + err)
                self.assertIn("but the approval was stored", err)

    def test_an_error_on_revoke_is_checked_by_reading_again(self):
        for mode in ("500", "drop"):
            with self.subTest(mode=mode):
                Stub.current, Stub.answer_mode = self.lapsed(), mode
                code, out, err = self.run_tool("revoke", HANDLE, "--ticket", "QA-9", answers=(HANDLE,))
                self.assertEqual(code, 0, out + err)
                self.assertIn("but the approval is revoked", err)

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
