#!/usr/bin/env python3
"""Test the mod_cluster Server observation through Scribe on loopback."""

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
CLI = str(Path(os.environ.get("SCRIBE_CLI", SCRIBE.parent.parent / "scribe-cli")).resolve())
SCRIPT = SCRIBE / "http-mcmp.lua"
SPEC = HERE / "http-mcmp.spec.lua"
SOURCE_VERSION = b"mod_cluster/1.3.20.Final"


def response(*headers, status=200):
    return b"\r\n".join((
        f"HTTP/1.1 {status} fixture-private-status".encode(), *headers,
        b"Content-Length: 0", b"Connection: close", b"", b"",
    ))


def server(value=SOURCE_VERSION):
    return b"SeRvEr: " + value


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
            # The client can close early after rejecting an oversized header block.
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


class HttpMcmpTest(unittest.TestCase):
    wire_runs = 0
    zero_wire_runs = 0

    @classmethod
    def tearDownClass(cls):
        print(f"{cls.wire_runs} single HEAD / runs and {cls.zero_wire_runs} zero-wire runs")

    def run_cli(self, *args, rc=0):
        proc = subprocess.run(
            [CLI, "--dialect", "sirius", "--script", str(SCRIPT), "--timeout", "2s", *args],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proc.returncode, rc, proc.stdout + proc.stderr)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertNotIn("fixture-private-", proc.stdout + proc.stderr)
        return record, proc.stdout + proc.stderr

    def invoke(self, payload, *, args=None, expect="completed", **target_fields):
        with paired_loopback_listeners(Handler, Loopback) as (endpoint, udp), tempfile.TemporaryDirectory() as temp:
            host, port = endpoint.server_address
            self.assertNotIn(port, {80, 443, 8000, 8008, 8080, 8443})
            target = {"host": host, "port": port, "protocol": "tcp", "state": "open"}
            facts_file = Path(temp) / "facts.json"
            facts_file.write_text(json.dumps([target | target_fields]), encoding="utf-8")
            with endpoint.serving(payload):
                record, output = self.run_cli(
                    "--facts", str(facts_file), "--args", json.dumps(args or {}),
                    rc=int(expect == "error"),
                )
                self.assertFalse(select([udp], [], [], 0)[0], "unexpected UDP datagram")
            self.assertFalse(select([endpoint.socket], [], [], 0)[0], "unhandled connection")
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
                names = {line.partition(b":")[0].lower() for line in headers}
                self.assertIn(b"host", names)
                self.assertLessEqual(names, {b"host", b"user-agent", b"connection"})
                type(self).wire_runs += 1
            else:
                self.assertEqual(endpoint.requests, [])
                type(self).zero_wire_runs += 1
            return record.get("output", {}).get("data", {}), output

    def assert_observation(
        self, payload, reason, *, status=200, version=None, secrets=(), **target_or_args
    ):
        data, output = self.invoke(payload, **target_or_args)
        self.assertEqual(data["module"]["id"], "http-mcmp")
        self.assertEqual(data["reason"]["code"], reason)
        self.assertEqual(data["reason"]["status"], "unknown")
        self.assertEqual(data["io"], {
            "max_requests": 1, "requests_attempted": 1,
            "requests_succeeded": int(status is not None),
            "requests_failed": int(status is None), "bytes_received": 0,
        })
        identity = data["identity"]["observed"]
        self.assertNotIn("product", identity)
        self.assertNotIn("version", identity)
        self.assertEqual(identity.get("service"), "http" if status is not None else None)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "observed" if version else "inconclusive")
        self.assertEqual(assessment["confidence"], "high" if version else "none")
        if status is None:
            self.assertNotIn("observations", assessment)
        else:
            expected = {"http_status": status}
            if version:
                expected["advertised_version"] = version
            self.assertEqual(assessment["observations"], expected)
        for secret in secrets:
            self.assertNotIn(secret, output)
        return data

    def test_composition_check_and_list(self):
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

    def test_exact_product_version_and_redaction(self):
        complex_field = (
            b"Apache/2.4.62 (fixture-private-comment (mod_cluster/99.98) \\) \\\\)"
            b"\t" + SOURCE_VERSION + b" other-product/fixture-private-version"
        )
        boundary = SOURCE_VERSION + b" " + b"x" * (511 - len(SOURCE_VERSION))
        cases = (
            (complex_field, 200, "1.3.20.Final"),
            (b"mod_cluster/2.0", 204, "2.0"),
            (b"mod_cluster/00.1.2.3.4.Final", 206, "00.1.2.3.4.Final"),
            (boundary, 200, "1.3.20.Final"),
            (b"mod_cluster/1." + b"8" * 30, 200, "1." + "8" * 30),
        )
        for value, status, version in cases:
            with self.subTest(value=value):
                self.assert_observation(
                    response(
                        server(value), b"Set-Cookie: fixture-private-cookie=1",
                        b"X-Node: fixture-private-node", status=status,
                    ),
                    "server_version_advertised", status=status, version=version,
                    secrets=("Apache/2.4.62", "99.98", "other-product", "mod_cluster/" + version),
                )

    def test_absent_and_lookalikes(self):
        self.assert_observation(response(b"X-Server: " + SOURCE_VERSION), "server_absent")
        values = (
            b"Apache/2.4 (mod_cluster/1.3.20.Final (nested))",
            b"xmod_cluster/1.3.20.Final mod_cluster-extra/1.3.20.Final",
            b"mod-cluster/1.3.20.Final MOD_CLUSTER/1.3.20.Final",
            b"Apache/mod_cluster",
        )
        for value in values:
            with self.subTest(value=value):
                self.assert_observation(
                    response(server(value)), "server_product_absent", secrets=("1.3.20.Final",),
                )

    def test_bad_syntax_unsupported_versions_and_ambiguity(self):
        cases = {
            "server_malformed": (
                (server(b""),), (server(b"(" + SOURCE_VERSION + b")"),),
                (server(SOURCE_VERSION + b" (fixture-private-unclosed"),),
                (server(SOURCE_VERSION + b" (dangling\\"),),
                (server(SOURCE_VERSION + b" " + b"(" * 9 + b")" * 9),),
                (server(SOURCE_VERSION + b"(comment)"),),
                (server(SOURCE_VERSION + b", Other/1"),),
                (server(SOURCE_VERSION + b"/extra"),),
                (server(SOURCE_VERSION + b" Other/"),),
                (server(b"mod_cluster /1.3.20.Final"),),
                (server(b"mod_cluster/"),),
            ),
            "server_version_unsupported": (
                (server(b"mod_cluster"),), (server(b"mod_cluster/1"),),
                (server(b"mod_cluster/1..3"),), (server(b"mod_cluster/1.3."),),
                (server(b"mod_cluster/1.3.20.final"),), (server(b"mod_cluster/1.3.20.Finalx"),),
                (server(SOURCE_VERSION + b"-fixture-private-suffix"),),
                (server(b"mod_cluster/1." + b"8" * 31),),
            ),
            "server_ambiguous": (
                (server(SOURCE_VERSION + b" " + SOURCE_VERSION),),
                (server(SOURCE_VERSION + b" mod_cluster/4.5.6"),),
                (server(SOURCE_VERSION + b" mod_cluster"),),
                (server(), server()), (server(), server(b"mod_cluster/4.5.6")),
                (server(), server(b"Other/1")), (server(b""), server()),
            ),
        }
        for reason, fixtures in cases.items():
            for headers in fixtures:
                with self.subTest(headers=headers):
                    self.assert_observation(
                        response(*headers), reason, secrets=("1.3.20.Final", "4.5.6"),
                    )

    def test_capture_and_final_http_response(self):
        for headers in (
            (server(SOURCE_VERSION + b" " + b"x" * (512 - len(SOURCE_VERSION))),),
            (server(),) * 17,
        ):
            with self.subTest(header_length=len(headers[0]), fields=len(headers)):
                self.assert_observation(
                    response(*headers), "server_truncated", secrets=("1.3.20.Final",),
                )
        for payload in (
            b"HTTP/1.1 200 OK\r\nServer: " + SOURCE_VERSION + b"\r\n",
            b"HTTP/1.1 103 Early Hints\r\nServer: " + SOURCE_VERSION + b"\r\n\r\n",
            response(server(SOURCE_VERSION + b" (bad\x01)")),
            response(server(), b"X-Oversized: " + b"x" * 65536),
            b"fixture-private-invalid-status\r\n",
        ):
            with self.subTest(start=payload[:40]):
                self.assert_observation(
                    payload, "transport_error", status=None, secrets=("1.3.20.Final",),
                )
        interim = b"HTTP/1.1 103 Early Hints\r\nServer: " + SOURCE_VERSION + b"\r\n\r\n"
        self.assert_observation(interim + response(), "server_absent", secrets=("1.3.20.Final",))
        self.assert_observation(
            interim + response(server(b"mod_cluster/2.3")), "server_version_advertised",
            version="2.3", secrets=("1.3.20.Final",),
        )

    def test_redirect_challenge_and_other_statuses(self):
        with TCPServer(("127.0.0.1", 0), Handler) as destination:
            host, port = destination.server_address
            location = f"Location: http://{host}:{port}/fixture-private-redirect".encode()
            self.assert_observation(
                response(server(), location, status=302), "http_status_ineligible",
                status=302, secrets=("1.3.20.Final",),
            )
            self.assertFalse(select([destination.socket], [], [], 0)[0], "redirect destination contacted")
        for status, headers in (
            (401, (b'WWW-Authenticate: Basic realm="fixture-private-realm"',)),
            (407, ()),
            (200, (b'Proxy-Authenticate: Basic realm="fixture-private-realm"',)),
        ):
            with self.subTest(status=status):
                self.assert_observation(
                    response(server(), *headers, status=status), "http_auth_challenge",
                    status=status, secrets=("1.3.20.Final",),
                )
        for status in (304, 404, 500):
            with self.subTest(status=status):
                self.assert_observation(
                    response(server(), status=status), "http_status_ineligible",
                    status=status, secrets=("1.3.20.Final",),
                )

    def test_dispatch_and_argument_validation(self):
        payload = response(server())
        filtered = {"dispatch_mode": "identity-filtered"}
        for target in ({"service": "ssh"}, {"service": "HTTPS", "args": filtered},
                       {"product": "mod_cluster", "args": filtered}):
            with self.subTest(target=target):
                self.assert_observation(
                    payload, "server_version_advertised", version="1.3.20.Final", **target,
                )
        for expect, options, skip_code in (
            ("skipped", {"args": {"dispatch_mode": "disabled"}}, "dispatch_disabled"),
            ("skipped", {"args": filtered}, "identity_missing"),
            ("skipped", {"args": filtered, "service": "ssh"}, "identity_mismatch"),
            ("skipped", {"state": "closed"}, "endpoint_closed"),
            ("skipped", {"protocol": "udp"}, "script hints exclude supplied endpoint facts"),
        ):
            with self.subTest(options=options):
                _, output = self.invoke(payload, expect=expect, **options)
                if skip_code:
                    self.assertIn(skip_code, output)
        for args in (
            {"path": "/fixture-private-path"}, {"http-mcmp.path": "/"},
            {"method": "GET"}, {"headers": {"Authorization": "fixture-private-credential"}},
            {"username": "fixture-private-user"}, {"follow_redirects": True},
            {"dispatch_mode": "fixture-private-mode"},
            {"skip_conflicting_product_at": 0}, {"skip_conflicting_product_at": 1.1},
            {"skip_conflicting_product_at": "0.9"}, {"skip_conflicting_product_at": False},
            {"dispatch_mode": "disabled", "skip_conflicting_product_at": 0},
        ):
            with self.subTest(args=args):
                self.invoke(payload, args=args, expect="error")

    def test_conflicting_product_cutoff(self):
        payload = response(server())
        cutoff = {"skip_conflicting_product_at": 0.9}
        for fields in (
            {"product": "Apache", "confidence": 1.0},
            {"product": "Apache", "confidence": 0.89, "args": cutoff},
            {"product": "mod_cluster", "confidence": 1.0, "args": cutoff},
            {"product": "unknown", "confidence": 1.0, "args": cutoff},
            {"product": "Apache", "args": cutoff},
        ):
            with self.subTest(fields=fields):
                self.assert_observation(
                    payload, "server_version_advertised", version="1.3.20.Final", **fields,
                )

        control = self.assert_observation(
            payload, "server_version_advertised", version="1.3.20.Final",
            product="Apache", confidence=0.9,
        )
        supplied = control["identity"]["supplied"].get("confidence")
        expected = os.environ.get("SCRIBE_EXPECT_CONFIDENCE")
        if expected is not None:
            self.assertEqual(supplied, 0.9 if expected == "1" else None)
        if supplied is None:
            self.assert_observation(
                payload, "server_version_advertised", version="1.3.20.Final",
                product="Apache", confidence=0.9, args=cutoff,
            )
        else:
            self.assertEqual(supplied, 0.9)
            _, output = self.invoke(
                payload, product="Apache", confidence=0.9, args=cutoff, expect="skipped",
            )
            self.assertIn("conflicting_product", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
