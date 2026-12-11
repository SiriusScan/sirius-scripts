#!/usr/bin/env python3
"""Exercise the composed inventory against loopback Gopher menus."""

import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import StreamRequestHandler, TCPServer
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "gopher-ls.lua"
CLI = os.environ.get("SCRIBE_CLI", "scribe")
DOT = b".\r\n"
TEXT = b"0fixture-private-title\t/fixture-private-selector\tfixture-private-host.invalid\t70\r\n"
INFO = b"ifixture-private-welcome\tfake\tnull.host\t0\r\n"
ERROR = b"3fixture-private-error\t\terror.host\t1\r\n"


class GopherHandler(StreamRequestHandler):
    timeout = 4

    def handle(self):
        request = self.rfile.readline(4096)
        try:
            for index, fragment in enumerate(self.server.fragments):
                if index:
                    time.sleep(0.02)
                self.request.sendall(fragment)
            self.request.shutdown(socket.SHUT_WR)
            while chunk := self.rfile.read(4096):
                request += chunk
        except (BrokenPipeError, ConnectionResetError):
            # A transport overflow lets the host close before the last write.
            pass
        finally:
            self.server.requests.append(request)


class GopherInventoryTest(unittest.TestCase):
    def run_fixture(self, response, *, expected="completed", args=None, **facts):
        with TCPServer(("127.0.0.1", 0), GopherHandler) as server, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as secondary, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            host, port = server.server_address
            self.assertGreater(port, 1024)
            secondary.bind((host, 0))
            secondary.listen()
            secondary_port = secondary.getsockname()[1]
            udp.bind((host, port))
            fragments = response(secondary_port) if callable(response) else response
            server.fragments = (fragments,) if isinstance(fragments, bytes) else fragments
            server.requests = []

            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", **facts}
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                with tempfile.TemporaryDirectory() as directory:
                    facts_path = Path(directory) / "facts.json"
                    facts_path.write_text(json.dumps([endpoint]), encoding="utf-8")
                    proc = subprocess.run(
                        [CLI, "--dialect", "sirius", "--script", str(SCRIPT),
                         "--facts", str(facts_path), "--args", json.dumps(args or {}),
                         "--timeout", "2s"],
                        capture_output=True, text=True, timeout=10, check=False,
                    )
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket, secondary, udp], [], [], 0)[0],
                             "unexpected extra TCP connection or UDP packet")
            self.assertEqual(server.requests, [b"\r\n"] if expected == "completed" else [])

        output_text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), output_text)
        for sentinel in ("fixture-private-", "error.host", "null.host"):
            self.assertNotIn(sentinel, output_text)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        output = record.get("output") or {}
        self.assertFalse(record.get("findings"))
        self.assertFalse(output.get("findings"))
        if expected == "skipped":
            return output
        if expected == "error":
            return record["error"]
        data = output["data"]
        self.assertNotIn(str(secondary_port), json.dumps(data["assessment"]))
        self.assertEqual(data["module"]["id"], "gopher-ls")
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["requests_succeeded"] + data["io"]["requests_failed"], 1)
        return data

    def assert_counts(self, data, text, directories, other):
        self.assertEqual(data["reason"]["code"], "observed", data)
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["observations"], {
            "selectable_entry_count": text + directories + other,
            "text_count": text,
            "directory_count": directories,
            "other_entry_count": other,
        })

    def assert_inconclusive(self, data, reason):
        self.assertEqual(data["reason"]["code"], reason, data)
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertNotIn("observations", data["assessment"])

    def test_multirow_menu_and_off_port_target(self):
        def menu(secondary_port):
            linked = f"127.0.0.1\t{secondary_port}\r\n".encode()
            return (INFO + TEXT + b"1fixture-private-dir\t\t" + linked
                    + b"+\t/fixture-private-alternate\t" + linked
                    + b"7fixture-private-search\t/fixture-private-index\t" + linked
                    + b"hfixture-private-link\tURL:https://fixture-private-link.invalid/\t"
                    b"error.host\t1\t+\r\n" + DOT)

        data = self.run_fixture(menu, host="inventory.invalid", ip="127.0.0.1", service="http")
        self.assert_counts(data, 1, 1, 2)
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")

    def test_info_empty_and_error_menus(self):
        self.assert_counts(self.run_fixture(INFO + b"i\t\tnull.host\t0\r\n" + DOT), 0, 0, 0)
        for body, reason in ((DOT, "ambiguous_menu"), (b"", "incomplete_menu"),
                             (ERROR + DOT, "menu_error"), (INFO + ERROR + DOT, "menu_error"),
                             (TEXT + ERROR + DOT, "menu_error")):
            with self.subTest(body=body):
                self.assert_inconclusive(self.run_fixture(body), reason)

    def test_invalid_rows_and_non_gopher_decoys(self):
        for row in (
            b"0fixture-private-short\tselector\thost\r\n",
            TEXT.replace(b"\t70", b"\t0"),
            TEXT.replace(b"\t70", b"\t65536"),
            TEXT.replace(b"\t70", b"\t70x"),
            TEXT.replace(b"\t70", b"\t+70"),
            TEXT.replace(b"\t70", b"\t 70"),
            TEXT.replace(b".invalid", b"..invalid"),
            TEXT.replace(b".invalid", b"/invalid"),
            TEXT.replace(b"private", b"\x00"),
            TEXT.replace(b"private", b"\n"),
            TEXT.replace(b"fixture-private-title", b" "),
            b"X" + TEXT[1:],
            b"+" + TEXT[1:],
            b"\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + TEXT,
            b"220 fixture-private-smtp ESMTP\r\n" + TEXT,
            b"<html>fixture-private-html</html>\r\n" + TEXT,
        ):
            with self.subTest(row=row):
                self.assert_inconclusive(self.run_fixture(row + DOT), "invalid_menu")
        self.assert_inconclusive(self.run_fixture(TEXT + b"invalid\r\n" + DOT), "invalid_menu")

    def test_partial_and_fragmented_responses(self):
        for body in (TEXT, TEXT + b".\r", TEXT + b".\n", TEXT + TEXT[:-6], b"x" * 16384):
            with self.subTest(body=body):
                self.assert_inconclusive(self.run_fixture(body), "incomplete_menu")
        self.assert_inconclusive(self.run_fixture(TEXT.replace(b"\r\n", b"\n") + DOT), "invalid_menu")
        self.assert_inconclusive(self.run_fixture((TEXT, DOT, TEXT)), "invalid_menu")
        self.assert_inconclusive(self.run_fixture(TEXT + DOT + DOT), "invalid_menu")
        self.assert_counts(self.run_fixture((INFO[:17], INFO[17:] + TEXT[:10],
                                             TEXT[10:-1], b"\n.", b"\r", b"\n")), 1, 0, 0)

    def test_inspection_and_transport_limits(self):
        def exact_menu(size):
            base = INFO + TEXT + DOT
            return base.replace(b"welcome", b"welcome" + b"x" * (size - len(base)), 1)

        data = self.run_fixture(exact_menu(16384))
        self.assert_counts(data, 1, 0, 0)
        self.assertEqual(data["io"]["bytes_received"], 16384)
        self.assert_counts(self.run_fixture(b"0a\t\tb\t1\r\n" * 1600 + DOT), 1600, 0, 0)
        for size in (16385, 65536):
            with self.subTest(size=size):
                data = self.run_fixture(exact_menu(size))
                self.assert_inconclusive(data, "response_incomplete")
                self.assertEqual(data["io"]["bytes_received"], size)
                self.assertEqual(data["io"]["requests_succeeded"], 1)
        data = self.run_fixture(exact_menu(65537))
        self.assert_inconclusive(data, "transport_error")
        self.assertEqual(data["io"]["bytes_received"], 0)
        self.assertEqual(data["io"]["requests_failed"], 1)

    def test_zero_wire_skips_and_identity_filtered_admission(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for facts, code in (
            ({"args": strict}, "identity_missing"),
            ({"args": strict, "service": "gopher-proxy"}, "identity_mismatch"),
            ({"args": strict, "service": "gopher", "product": "unrelated"}, "identity_mismatch"),
            ({"args": strict, "service": "http", "product": "Gophernicus"}, "identity_mismatch"),
            ({"args": {"dispatch_mode": "disabled"}, "service": "gopher"}, "dispatch_disabled"),
            ({"protocol": "udp"}, None),
            ({"state": "closed"}, "endpoint_closed"),
            ({"state": "filtered"}, "endpoint_filtered"),
            ({"port": 0}, "invalid_port"),
            ({"tls": True}, "tls_forbidden"),
        ):
            with self.subTest(facts=facts):
                output = self.run_fixture(TEXT + DOT, expected="skipped", **facts)
                if code:
                    self.assertIn(f"code={code}", output["logs"])
                else:
                    self.assertIn("script hints exclude", output["skip_reason"])
        for facts in ({"service": " GoPhEr "}, {"product": "Gophernicus"}):
            with self.subTest(facts=facts):
                data = self.run_fixture(TEXT + DOT, args=strict, **facts)
                self.assert_counts(data, 1, 0, 0)
                self.assertEqual(data["module"]["dispatch_mode"], "identity-filtered")

    def test_optional_product_confidence_filter(self):
        args = {"skip_conflicting_product_at": 0.9}
        weak = self.run_fixture(TEXT + DOT, args=args, product="unrelated", confidence=0.89)
        self.assert_counts(weak, 1, 0, 0)
        self.assert_counts(self.run_fixture(TEXT + DOT, args=args, product="Gophernicus", confidence=1), 1, 0, 0)
        if "confidence" in weak["identity"]["supplied"]:
            self.assertEqual(weak["identity"]["supplied"]["confidence"], 0.89)
            output = self.run_fixture(TEXT + DOT, expected="skipped", args=args,
                                      service="gopher", product="unrelated", confidence=0.9)
            self.assertIn("code=conflicting_product", output["logs"])
        else:
            self.assert_counts(self.run_fixture(TEXT + DOT, args=args, service="gopher",
                                                product="unrelated", confidence=0.9), 1, 0, 0)

    def test_custom_arguments_rejected_before_connecting(self):
        for args in (
            {"selector": "/fixture-private-selector"}, {"host": "fixture-private-arg"}, {"port": 70},
            {"payload": "fixture-private-arg"}, {"headers": {"host": "fixture-private-arg"}},
            {"timeout": 2}, {"maxfiles": 1}, {"read_bytes": 16},
            {"dispatch_mode": "disabled", "selector": "fixture-private-arg"},
            {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": 0},
        ):
            with self.subTest(args=args):
                error = self.run_fixture(TEXT + DOT, expected="error", args=args)
                self.assertTrue(any(message in error for message in (
                    "Unsupported argument", "unsupported dispatch_mode", "skip_conflicting_product_at",
                )), error)

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring" / "compose.py"),
                 "--spec", str(HERE / "gopher-ls.spec.lua"), "--output", str(output),
                 "--check-with", CLI],
                check=True, capture_output=True, timeout=10,
            )
            self.assertEqual(output.read_bytes(), SCRIPT.read_bytes())
        listing = subprocess.run(
            [CLI, "--list-modules", "--dialect", "sirius", "--script", str(SCRIPT)],
            check=True, capture_output=True, timeout=10,
        )
        record, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(record["match"], {"protocols": ["tcp"]})
        self.assertEqual(record["warnings"], [])


if __name__ == "__main__":
    unittest.main()
