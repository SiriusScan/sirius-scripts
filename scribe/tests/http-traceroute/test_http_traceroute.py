#!/usr/bin/env python3
"""Exercise the native Via observer against raw HTTP fixtures on loopback."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import unittest

sys.dont_write_bytecode = True

TEST_DIR = Path(__file__).resolve().parent
REPO = TEST_DIR.parents[2]
SCRIPT = REPO / "scribe/http-traceroute.lua"
SPEC = TEST_DIR / "http-traceroute.spec.lua"
CLI = Path(os.environ.get("SCRIBE_CLI", REPO.parent / "scribe-cli")).resolve()
sys.path.insert(0, str(REPO / "scribe/authoring"))
import compose  # noqa: E402


def response(*headers: bytes, status: bytes = b"200 OK") -> bytes:
    return b"\r\n".join(
        (b"HTTP/1.1 " + status, *headers, b"Content-Length: 0", b"Connection: close", b"", b"")
    )


class Server:
    def __init__(self, listener: socket.socket, payload: bytes):
        self.listener = listener
        self.port = listener.getsockname()[1]
        self.payload = payload
        self.connections = 0
        self.requests: list[bytes] = []
        self.errors: list[OSError] = []
        self.stop = threading.Event()

    def serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            self.connections += 1
            with conn:
                conn.settimeout(2)
                request = b""
                try:
                    while b"\r\n\r\n" not in request and len(request) < 8192:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        request += chunk
                    self.requests.append(request)
                    conn.sendall(self.payload)
                except (BrokenPipeError, ConnectionResetError):
                    # A client can close after rejecting oversized response headers.
                    pass
                except OSError as error:
                    self.errors.append(error)


@contextmanager
def loopback(payload: bytes):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.03)
        server = Server(listener, payload)
        thread = threading.Thread(target=server.serve, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.stop.set()
            thread.join(3)
            if thread.is_alive() or server.errors:
                raise RuntimeError(f"loopback server failed to stop cleanly: {server.errors}")


def via(value: bytes) -> bytes:
    return b"Via: " + value


class HttpTracerouteTest(unittest.TestCase):
    def run_cli(self, *args, rc=0):
        proc = subprocess.run(
            [str(CLI), "--dialect", "sirius", "--script", str(SCRIPT), *args],
            cwd=REPO,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, rc, proc.stdout + proc.stderr)
        records = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(records), 1, proc.stdout + proc.stderr)
        return records[0], proc.stdout + proc.stderr

    def invoke(self, payload, *, service=None, args=None, protocol="tcp", rc=0):
        with loopback(payload) as server:
            cli = ["--host", "127.0.0.1", "--port", str(server.port), "--protocol", protocol]
            self.assertNotIn(server.port, {80, 443, 8000, 8080, 8443})
            if service is not None:
                cli.extend(("--service", service))
            if args is not None:
                cli.extend(("--args", json.dumps(args)))
            record, output = self.run_cli(*cli, rc=rc)
        return record, output, server

    def assert_one_head(self, server):
        self.assertEqual(server.connections, 1)
        self.assertEqual(len(server.requests), 1)
        head, trailing = server.requests[0].split(b"\r\n\r\n", 1)
        self.assertEqual(trailing, b"")
        request_line, *headers = head.split(b"\r\n")
        self.assertEqual(request_line, b"HEAD / HTTP/1.1")
        names = {header.split(b":", 1)[0].lower() for header in headers}
        self.assertIn(b"host", names)
        self.assertLessEqual(names, {b"host", b"user-agent", b"connection"})

    def assert_observation(self, payload, reason, count=None, *, secrets=(), **kwargs):
        record, output, server = self.invoke(payload, **kwargs)
        self.assert_one_head(server)
        self.assertEqual(record["status"], "completed")
        self.assertEqual(record["verdict"], "unknown")
        result = record["output"]
        self.assertEqual(result.get("findings", []), [])
        data = result["data"]
        self.assertEqual(data["module"]["id"], "http-traceroute")
        self.assertEqual(data["reason"]["code"], reason)
        self.assertEqual(data["reason"]["status"], "unknown")
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["bytes_received"], 0)
        failed = reason == "transport_error"
        self.assertEqual(data["io"]["requests_failed"], int(failed))
        self.assertEqual(data["io"]["requests_succeeded"], int(not failed))
        identity = data["identity"]["observed"]
        self.assertLessEqual(set(identity), {"service", "confidence", "basis"})
        self.assertEqual(identity.get("service"), None if failed else "http")
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        if count is None:
            self.assertEqual(assessment["outcome"], "inconclusive")
            self.assertNotIn("observations", assessment)
        else:
            self.assertEqual(assessment["outcome"], "observed")
            self.assertEqual(assessment["observations"], {"via_entry_count": count})
            self.assertIs(type(assessment["observations"]["via_entry_count"]), int)
        for secret in secrets:
            self.assertNotIn(secret, output)

    def test_compose_byte_parity_check_and_list(self):
        expected = compose.compose_source(SPEC.read_text(encoding="utf-8")).encode("utf-8")
        self.assertEqual(SCRIPT.read_bytes(), expected)
        checked, _ = self.run_cli("--check")
        self.assertEqual(checked["status"], "checked")
        listed, _ = self.run_cli("--list-modules")
        self.assertEqual(listed["dialect"], "sirius")
        self.assertEqual(listed["match"], {"protocols": ["tcp"]})
        self.assertEqual(listed["warnings"], [])

    def test_standard_forms_repeated_fields_and_comments(self):
        cases = [
            ("example", [via(b"1.0 fred, 1.1 p.example.net")], 2),
            ("repeated_and_case_insensitive", [via(b"1.1 dup, 1.1 dup"), b"vIa: 2 dup"], 3),
            ("named_protocol_port_and_whitespace", [via(b" HTTP/1.1\t example.net:8038 , 2 192.0.2.10 ")], 2),
            ("token_characters", [via(b"!#$%&'*+-.^_`|~/1 gate!~")], 1),
            ("quoted_comma_inside_comment", [via(b'1.1 relay ("tag, 2 fake"), 2 actual')], 2),
            ("escaped_and_nested_comments", [via(rb"1.1 relay (outer\, (inner, 2 fake) \) \( \\), 2 actual")], 2),
            ("empty_comment_and_obstext", [via("1.1 relay (), 2 actual (café, test)".encode())], 2),
            ("capture_boundary", [via(b"1 " + b"p" * 510)] * 16, 16),
            ("many_members_one_field", [via(b", ".join([b"1 r"] * 102))], 102),
            ("dense_capture", [via(b",".join([b"1 r"] * 128))] * 16, 2048),
        ]
        for label, headers, count in cases:
            with self.subTest(label=label):
                self.assert_observation(response(*headers), "via_metadata_observed", count)

    def test_malformed_or_unsupported_via_is_atomic(self):
        cases = {
            "missing_rws": [b"HTTP/1.1"],
            "missing_protocol_version": [b"HTTP/ relay"],
            "excess_protocol_slash": [b"HTTP/1.1/3 relay"],
            "quoted_recipient": [b'1.1 "a, 2 b"'],
            "ipv6_literal": [b"1.1 [2001:db8::1]:8080"],
            "port_without_digits": [b"1.1 relay:"],
            "pseudonym_with_port": [b"1.1 a#b:80"],
            "malformed_host_escape_with_port": [b"1.1 a%zz:80"],
            "nonnumeric_port": [b"1.1 relay:81x"],
            "authority_or_url": [b"1.1 https://user:secret@host/next"],
            "missing_comment_space": [b"1.1 relay(comment)"],
            "stray_after_comment": [b"1.1 relay (comment) extra"],
            "two_comments": [b"1.1 relay (one) (two)"],
            "quotes_do_not_escape_parentheses": [b'1.1 relay ("unbalanced ( parenthesis")'],
            "unclosed_comment": [b"1.1 relay (comment, 2 actual"],
            "too_deep": [b"1.1 relay " + b"(" * 9 + b")" * 9],
            "dangling_escape": [b"1.1 relay (bad\\"],
            "leading_empty_member": [b", 1.1 relay"],
            "interior_empty_member": [b"1.1 relay, , 2 actual"],
            "trailing_comma": [b"1.1 relay,"],
            "only_separators": [b", ,"],
            "malformed_second_field": [b"1.1 valid", b"garbled"],
            "comment_spanning_fields": [b"1.1 relay (one", b"two), 2 actual"],
            "escapes_outside_comment": [rb"1.1 relay\, 2 actual"],
        }
        for label, values in cases.items():
            with self.subTest(label=label):
                self.assert_observation(response(*map(via, values)), "via_header_malformed")

    def test_missing_empty_oversized_and_transport(self):
        cases = [
            ("absent", response(), "via_header_absent"),
            ("empty", response(via(b"\t  ")), "via_header_empty"),
            ("valid_then_empty", response(via(b"1.1 valid"), via(b"")), "via_header_empty"),
            ("field_over_cap", response(via(b"1 " + b"p" * 511)), "via_header_truncated"),
            ("repeated_over_cap", response(*[via(b"1 relay")] * 17), "via_header_truncated"),
            ("invalid_field_byte", response(via(b"1.1 relay (bad\x01)")), "transport_error"),
            ("wire_headers_over_cap", response(via(b"1.1 valid"), b"X-Noise: " + b"x" * 65536), "transport_error"),
            ("truncated_header_block", b"HTTP/1.1 200 OK\r\nVia: 1.1 usable\r\n", "transport_error"),
            ("non_http_response", b"plain transport data\r\n", "transport_error"),
            ("connection_closed_without_response", b"", "transport_error"),
        ]
        for label, payload, reason in cases:
            with self.subTest(label=label):
                self.assert_observation(payload, reason)

    def test_custom_headers_and_sensitive_values(self):
        decoys = (
            b"X-Via: 1.1 decoy-via",
            b"Forwarded: for=forwarded-secret",
            b"X-Forwarded-For: xff-secret",
            b"Server: server-secret",
            b"Set-Cookie: cookie-secret",
        )
        secrets = ("decoy-via", "forwarded-secret", "xff-secret", "server-secret", "cookie-secret")
        self.assert_observation(response(*decoys), "via_header_absent", secrets=secrets)
        self.assert_observation(
            response(
                via(b"PrivateProtocol/PrivateVersion named.secret.example:9648 (hidden-comment https://private.example/path), 2 192.0.2.77"),
                *decoys,
            ),
            "via_metadata_observed",
            2,
            secrets=secrets + (
                "PrivateProtocol", "PrivateVersion", "named.secret.example", "9648",
                "hidden-comment", "private.example", "192.0.2.77",
            ),
        )

    def test_auth_and_redirect(self):
        with loopback(response()) as destination:
            location = f"http://127.0.0.1:{destination.port}/redirect-secret".encode()
            cases = [
                (b"401 Unauthorized", b'WWW-Authenticate: Basic realm="challenge-secret"'),
                (b"407 Proxy Authentication Required", b'Proxy-Authenticate: Basic realm="challenge-secret"'),
                (b"302 Found", b"Location: " + location),
            ]
            for status, header in cases:
                with self.subTest(status=status):
                    for fields, reason, count in (
                        ((), "via_header_absent", None),
                        ((via(b"1 redirect-or-auth-via"),), "via_metadata_observed", 1),
                    ):
                        self.assert_observation(
                            response(header, *fields, status=status),
                            reason,
                            count,
                            secrets=("challenge-secret", "redirect-secret", "redirect-or-auth-via"),
                        )
        self.assertEqual(destination.connections, 0)
        self.assertEqual(destination.requests, [])

    def test_dispatch_admission_off_port(self):
        accepted = [
            ("missing_identity", None, None),
            ("unrelated_identity", "ssh", None),
            ("identity_filtered_http", "HTTP", {"dispatch_mode": "identity-filtered"}),
            ("generic_observer_cutoff", "http", {"skip_conflicting_product_at": 0.9}),
        ]
        for label, service, args in accepted:
            with self.subTest(label=label):
                self.assert_observation(
                    response(via(b"1.1 relay")), "via_metadata_observed", 1, service=service, args=args
                )

    def test_zero_io_for_disabled_ineligible_and_invalid(self):
        payload = response(via(b"1.1 relay"))
        for service, args, protocol in (
            ("http", {"dispatch_mode": "disabled"}, "tcp"),
            (None, {"dispatch_mode": "identity-filtered"}, "tcp"),
            ("ssh", {"dispatch_mode": "identity-filtered"}, "tcp"),
            ("http", None, "udp"),
        ):
            with self.subTest(service=service, args=args, protocol=protocol):
                record, _, server = self.invoke(payload, service=service, args=args, protocol=protocol)
                self.assertIn(record["status"], {"skipped", "excluded"})
                self.assertEqual(server.connections, 0)
                self.assertEqual(server.requests, [])

        for args in (
            {"method": "TRACE"},
            {"path": "/alt"},
            {"http-traceroute.path": "/alt"},
            {"http-traceroute.method": "GET"},
            {"headers": {"Max-Forwards": "0", "X-Test": "private-arg"}},
            {"max_forwards": 0},
            {"follow_redirects": True},
            {"authorization": "private-arg"},
            {"dispatch_mode": "unexpected"},
            {"skip_conflicting_product_at": 0},
            {"skip_conflicting_product_at": 1.1},
            {"dispatch_mode": "disabled", "extra": True},
        ):
            with self.subTest(args=args):
                record, output, server = self.invoke(payload, service="http", args=args, rc=1)
                self.assertEqual(record["status"], "error")
                self.assertEqual(server.connections, 0)
                self.assertEqual(server.requests, [])
                self.assertNotIn("private-arg", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
