#!/usr/bin/env python3
"""Exercise the Vary observation using raw HTTP responses on loopback."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
from select import select
from socketserver import StreamRequestHandler, TCPServer
import subprocess
import sys
import tempfile
from threading import Thread
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from loopback_listeners import paired_loopback_listeners

SCRIBE = HERE.parents[1]
CLI = Path(os.environ.get("SCRIBE_CLI", SCRIBE.parent.parent / "scribe-cli")).resolve()
SCRIPT = SCRIBE / "http-useragent-tester.lua"
SPEC = HERE / "http-useragent-tester.spec.lua"


def response(*headers, status=200):
    return b"\r\n".join((
        f"HTTP/1.1 {status} fixture-private-status".encode(), *headers,
        b"Content-Length: 0", b"Connection: close", b"", b"",
    ))


def vary(value):
    return b"VaRy: " + value


class Handler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = b""
        while len(request) < 8192 and b"\r\n\r\n" not in request:
            chunk = self.rfile.read1(4096)
            if not chunk:
                break
            request += chunk
        self.server.requests.append(request)
        try:
            self.wfile.write(self.server.payload)
        except (BrokenPipeError, ConnectionResetError):
            # The client can close while rejecting an oversized response.
            pass


class Loopback(TCPServer):
    def handle_error(self, request, client_address):
        self.errors.append(sys.exc_info()[1])

    @contextmanager
    def serving(self, payload):
        self.payload = payload
        self.requests = []
        self.errors = []
        thread = Thread(target=self.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield
        finally:
            self.shutdown()
            thread.join()
            if self.errors:
                raise self.errors[0]


class HttpUseragentTesterTest(unittest.TestCase):
    wire_runs = 0
    zero_wire_runs = 0

    @classmethod
    def tearDownClass(cls):
        print(f"{cls.wire_runs} single HEAD / runs and {cls.zero_wire_runs} zero-wire runs")

    def run_cli(self, *args, rc=0):
        proc = subprocess.run(
            [str(CLI), "--dialect", "sirius", "--script", str(SCRIPT), "--timeout", "2s", *args],
            capture_output=True, text=True, timeout=10,
        )
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, rc, output)
        self.assertNotIn("fixture-private-", output)
        record, = map(json.loads, proc.stdout.splitlines())
        return record, output

    def invoke(self, payload, *, args=None, expect="completed", **facts):
        with (
            paired_loopback_listeners(Handler, Loopback) as (endpoint, udp),
            tempfile.TemporaryDirectory() as temp,
        ):
            host, port = endpoint.server_address
            target = {"host": host, "port": port, "protocol": "tcp", "state": "open"} | facts
            facts_file = Path(temp) / "facts.json"
            facts_file.write_text(json.dumps([target]), encoding="utf-8")
            with endpoint.serving(payload):
                record, output = self.run_cli(
                    "--facts", str(facts_file), "--args", json.dumps(args or {}),
                    rc=int(expect == "error"),
                )
            self.assertFalse(select([udp, endpoint.socket], [], [], 0)[0], "unexpected network I/O")
            self.assertEqual(record["status"], expect, record)
            self.assertEqual(record["verdict"], "unknown", record)
            self.assertFalse(record.get("findings"))
            self.assertFalse(record.get("output", {}).get("findings"))
            if expect == "completed":
                request, = endpoint.requests
                head, trailing = request.split(b"\r\n\r\n", 1)
                self.assertEqual(trailing, b"")
                line, *headers = head.split(b"\r\n")
                self.assertEqual(line, b"HEAD / HTTP/1.1")
                seen = {}
                for header in headers:
                    name, value = header.split(b":", 1)
                    name = name.lower()
                    self.assertNotIn(name, seen)
                    seen[name] = value.strip()
                self.assertEqual(seen.pop(b"host"), f"{host}:{port}".encode())
                self.assertEqual(seen.pop(b"user-agent"), b"Go-http-client/1.1")
                self.assertIn(seen.pop(b"connection", None), (None, b"close"))
                self.assertEqual(seen, {}, "unexpected request headers")
                type(self).wire_runs += 1
            else:
                self.assertEqual(endpoint.requests, [])
                type(self).zero_wire_runs += 1
            return record.get("output", {}).get("data", {}), output

    def assert_observation(self, payload, reason, *, status=200, listed=None, **kwargs):
        data, _ = self.invoke(payload, **kwargs)
        self.assertEqual(data["module"]["id"], "http-useragent-tester")
        self.assertEqual(data["reason"]["code"], reason)
        self.assertEqual(data["reason"]["status"], "unknown")
        self.assertEqual(data["io"], {
            "max_requests": 1, "requests_attempted": 1,
            "requests_succeeded": int(status is not None),
            "requests_failed": int(status is None), "bytes_received": 0,
        })
        identity = data["identity"]["observed"]
        self.assertEqual(identity.get("service"), "http" if status is not None else None)
        self.assertNotIn("product", identity)
        self.assertNotIn("version", identity)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "observed" if listed is not None else "inconclusive")
        self.assertEqual(assessment["confidence"], "high" if listed is not None else "none")
        if status is None:
            self.assertNotIn("observations", assessment)
        else:
            observations = assessment["observations"]
            if listed is None:
                self.assertEqual(observations, {"http_status": status})
            else:
                self.assertEqual(set(observations), {"http_status", "vary_lists_user_agent"})
                self.assertEqual(observations["http_status"], status)
                self.assertIs(observations["vary_lists_user_agent"], listed)

    def test_compose_check_and_tcp_planner(self):
        with tempfile.TemporaryDirectory() as temp:
            generated = Path(temp) / SCRIPT.name
            subprocess.run([
                sys.executable, str(SCRIBE / "authoring/compose.py"),
                "--spec", str(SPEC), "--output", str(generated),
            ], check=True, capture_output=True, timeout=10)
            self.assertEqual(SCRIPT.read_bytes(), generated.read_bytes())
        checked, _ = self.run_cli("--check")
        self.assertEqual(checked["status"], "checked")
        listed, _ = self.run_cli("--list-modules")
        self.assertEqual(listed["dialect"], "sirius")
        self.assertEqual(listed["match"], {"protocols": ["tcp"]})
        self.assertEqual(listed["warnings"], [])

    def test_enumerations_and_redaction(self):
        for status, headers in (
            (200, (vary(b",\t User-AGENT ,, fixture-private-selector, "),)),
            (204, (b"Vary: Accept-Language,", b"vary: \tuser-agent", vary(b"USER-AGENT"))),
            (206, (vary(b""), vary(b"User-Agent"), vary(b"\t"))),
        ):
            with self.subTest(headers=headers):
                payload = response(
                    *headers, b"Set-Cookie: fixture-private-cookie=1",
                    b"Server: fixture-private-product", status=status,
                )
                self.assert_observation(payload, "vary_user_agent_listed", status=status, listed=True)
        for headers in (
            (vary(b"Accept-Encoding"),),
            (vary(b"User-Agent-Extra, X-User-Agent, User_Agent, *User-Agent"),),
            (vary(b",,Accept-Encoding\t ,"), b"VARY: accept-encoding, fixture-private-name"),
            (vary(b"!#$%&'+-.^_`|~0123456789*"),),
        ):
            with self.subTest(headers=headers):
                self.assert_observation(response(*headers), "vary_user_agent_unlisted", listed=False)

    def test_inconclusive_lists(self):
        cases = {
            "vary_absent": ((), (b"X-Vary: User-Agent",)),
            "vary_empty": ((vary(b""),), (vary(b" ,\t,, "), b"vary: \t")),
            "vary_wildcard": ((vary(b" *\t"),), (vary(b",*, "), vary(b""))),
            "vary_ambiguous": (
                (vary(b"*, User-Agent"),), (vary(b"User-Agent"), b"vary: *"),
                (vary(b"*"), vary(b"*")), (vary(b"*, Accept-Encoding"),),
            ),
            "vary_malformed": (
                (vary(b'"User-Agent"'),), (vary(b"User-Agent Fixture"),),
                (vary(b"User-Agent;fixture-private-parameter"),),
                (vary(b"User-Agent"), vary(b"(fixture-private-comment)")),
                (vary(b"User-Agent, \xc3\xa9"),), (vary(b"User-Agent\tX"),),
                (vary(b"*, \xc2\xa0"),), (vary(b"Accept/Encoding"),),
            ),
        }
        for reason, fixtures in cases.items():
            for headers in fixtures:
                with self.subTest(reason=reason, headers=headers):
                    self.assert_observation(response(*headers), reason)

    def test_capture_boundary_and_transport_errors(self):
        boundary = b"User-Agent," + b"x" * (512 - len(b"User-Agent,"))
        self.assert_observation(response(vary(boundary)), "vary_user_agent_listed", listed=True)
        self.assert_observation(
            response(*(vary(b"Accept") for _ in range(16))),
            "vary_user_agent_unlisted", listed=False,
        )
        for headers in (
            (vary(boundary + b"x"),),
            (vary(b"User-Agent"), vary(b"x" * 513)),
            (vary(b"Accept"),) * 16 + (vary(b"User-Agent"),),
        ):
            with self.subTest(lines=len(headers), first_length=len(headers[0])):
                self.assert_observation(response(*headers), "vary_truncated")
        for payload in (
            b"",
            b"HTTP/1.1 200 fixture-private-status\r\nVary: User-Agent\r\n",
            b"HTTP/1.1 103 Early Hints\r\nVary: User-Agent\r\n\r\n",
            b"fixture-private-invalid-http\r\n",
            response(vary(b"User-Agent, \x01")),
            response(vary(b"User-Agent, \xe9")),
            response(vary(b"User-Agent"), b"X-Large: " + b"x" * 65536),
        ):
            with self.subTest(prefix=payload[:40]):
                self.assert_observation(payload, "transport_error", status=None)

    def test_final_status_and_no_redirect(self):
        informational = b"HTTP/1.1 103 Early Hints\r\nVary: User-Agent\r\n\r\n"
        self.assert_observation(
            informational + response(vary(b"Accept-Encoding")),
            "vary_user_agent_unlisted", listed=False,
        )
        self.assert_observation(
            b"HTTP/1.1 103 Early Hints\r\nVary: *\r\n\r\n" + response(vary(b"User-Agent")),
            "vary_user_agent_listed", listed=True,
        )
        with TCPServer(("127.0.0.1", 0), Handler) as destination:
            host, port = destination.server_address
            location = f"Location: http://{host}:{port}/fixture-private-redirect".encode()
            self.assert_observation(
                response(vary(b"User-Agent"), location, status=302),
                "http_status_ineligible", status=302,
            )
            self.assertFalse(select([destination.socket], [], [], 0)[0], "redirect destination contacted")
        for status in (304, 401, 407, 500):
            with self.subTest(status=status):
                self.assert_observation(
                    response(vary(b"User-Agent"), status=status), "http_status_ineligible", status=status,
                )

    def test_dispatch_and_args(self):
        payload = response(vary(b"User-Agent"))
        filtered = {"dispatch_mode": "identity-filtered"}
        for options in (
            {"service": "ssh"},
            {"service": "HTTPS", "args": filtered},
            {"service": "HTTP", "product": "nginx", "confidence": 1.0,
             "args": filtered | {"skip_conflicting_product_at": 0.9}},
        ):
            with self.subTest(options=options):
                self.assert_observation(payload, "vary_user_agent_listed", listed=True, **options)
        for options, marker in (
            ({"args": {"dispatch_mode": "disabled"}}, "dispatch_disabled"),
            ({"args": filtered}, "identity_missing"),
            ({"args": filtered, "product": "nginx"}, "identity_missing"),
            ({"args": filtered, "service": "ssh"}, "identity_mismatch"),
            ({"state": "closed"}, "endpoint_closed"),
            ({"protocol": "udp"}, "script hints exclude supplied endpoint facts"),
        ):
            with self.subTest(options=options):
                _, output = self.invoke(payload, expect="skipped", **options)
                self.assertIn(marker, output)
        for args in (
            {"useragents": ["fixture-private-agent"]},
            {"http-useragent-tester.useragents": ["fixture-private-agent"]},
            {"headers": {"Authorization": "fixture-private-credential"}},
            {"path": "/fixture-private-path"},
            {"follow_redirects": True},
            {"dispatch_mode": "fixture-private-mode"},
            {"skip_conflicting_product_at": 0},
            {"skip_conflicting_product_at": 1.1},
            {"skip_conflicting_product_at": "0.9"},
            {"skip_conflicting_product_at": False},
            {"dispatch_mode": "disabled", "skip_conflicting_product_at": 0},
        ):
            with self.subTest(args=args):
                self.invoke(payload, args=args, expect="error")


if __name__ == "__main__":
    unittest.main()
