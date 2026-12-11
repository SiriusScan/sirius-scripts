#!/usr/bin/env python3
"""Exercise the compiled module against two loopback HTTP listeners."""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

FIXTURES = Path(__file__).resolve().parent
REPO = FIXTURES.parents[2]
MODULE = REPO / "scribe/http-wordpress-enum.lua"
CLI = Path(os.environ.get("SCRIBE_CLI", REPO.parent / "scribe-cli"))

PLUGIN = "/wp-content/plugins/PRIVATE_PLUGIN/assets/example.js"
THEME = "/wp-content/themes/PRIVATE_THEME/style.css"


def document(markup):
    return f"<!doctype html><html><head>{markup}</head><body></body></html>"


class Handler(http.server.BaseHTTPRequestHandler):
    def handle_one_request(self):
        # Observe any wire request regardless of its method.
        self.raw_requestline = self.rfile.readline(65537)
        if not self.raw_requestline or not self.parse_request():
            self.close_connection = True
            return
        server = self.server
        with server.lock:
            server.requests.append((self.requestline, dict(self.headers)))
            status, body, headers = server.response
        self.send_response_only(status)
        for name, value in headers:
            self.send_header(name, value)
        if all(name.lower() != "content-length" for name, _ in headers):
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *_args):
        pass


class Listener(http.server.ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.lock = threading.Lock()
        self.connections = 0
        self.requests = []
        self.total_connections = 0
        self.total_requests = 0
        self.set_response("")
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(3)
        with self.lock:
            self.connections += 1
        return conn, addr

    def set_response(self, body, status=200, headers=None):
        if isinstance(body, str):
            body = body.encode()
        if headers is None:
            headers = [("Content-Type", "text/html; charset=UTF-8")]
        with self.lock:
            self.response = status, body, headers
            self.total_connections += self.connections
            self.total_requests += len(self.requests)
            self.connections = 0
            self.requests.clear()

    def snapshot(self):
        with self.lock:
            return self.connections, list(self.requests)

    def totals(self):
        with self.lock:
            return self.total_connections + self.connections, self.total_requests + len(self.requests)

    def close(self):
        self.shutdown()
        self.server_close()
        self.thread.join()


class WordPressEnumTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = Listener()
        cls.secondary = Listener()

    @classmethod
    def tearDownClass(cls):
        for name, listener in (("origin", cls.origin), ("secondary", cls.secondary)):
            connections, requests = listener.totals()
            print(f"{CLI}: {name} observed {connections} TCP connections, {requests} HTTP requests")
            listener.close()

    def cli(self, *args, rc=0):
        result = subprocess.run(
            [str(CLI), "--dialect", "sirius", "--script", str(MODULE), *args],
            capture_output=True, text=True, cwd=REPO, timeout=15,
        )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, rc, output)
        for private in ("PRIVATE_", "PRIVATE_PLUGIN", "PRIVATE_THEME", "6.17.913"):
            self.assertNotIn(private, output)
        records = [json.loads(line) for line in result.stdout.splitlines() if line]
        self.assertEqual(len(records), 1, output)
        return records[0]

    def target(self, body="", *, status=200, headers=None, connects=1, record_status="completed",
               args=None, service=None, product=None, protocol="tcp"):
        self.origin.set_response(body, status, headers)
        self.secondary.set_response("")
        cli = ["--host", "127.0.0.1", "--port", str(self.origin.server_port), "--protocol", protocol]
        if service is not None:
            cli += ["--service", service]
        if product is not None:
            cli += ["--product", product]
        if args is not None:
            cli += ["--args", json.dumps(args)]
        rec = self.cli(*cli, rc=int(record_status == "error"))
        if protocol == "udp":
            self.assertIn(rec["status"], ("skipped", "excluded"))
        else:
            self.assertEqual(rec["status"], record_status)
        seen_connections, requests = self.origin.snapshot()
        self.assertEqual(seen_connections, connects)
        self.assertEqual(len(requests), connects)
        self.assertEqual(self.secondary.snapshot(), (0, []))
        if connects:
            line, wire_headers = requests[0]
            self.assertEqual(line, "GET / HTTP/1.1")
            names = {name.lower() for name in wire_headers}
            self.assertEqual(wire_headers["Host"], f"127.0.0.1:{self.origin.server_port}")
            self.assertLessEqual(names, {"host", "user-agent", "connection"})
        if record_status == "completed":
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(rec["output"].get("findings", []), [])
            data = rec["output"]["data"]
            self.assertNotIn("product", data["identity"]["observed"])
            self.assertNotIn("version", data["identity"]["observed"])
            self.assertEqual(data["io"]["requests_attempted"], connects)
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            return data
        return rec

    def assert_counts(self, data, plugin, theme):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed" if plugin or theme else "not_matched")
        self.assertEqual(assessment["observations"], {"plugin_references": plugin, "theme_references": theme})

    def assert_inconclusive(self, data, reason):
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertNotIn("observations", data["assessment"])
        self.assertEqual(data["reason"]["code"], reason)

    def test_composition_check_and_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            generated = Path(tmp) / MODULE.name
            subprocess.run(
                ["python3", str(REPO / "scribe/authoring/compose.py"), "--spec",
                 str(FIXTURES / "http-wordpress-enum.spec.lua"), "--output", str(generated)],
                capture_output=True, check=True, cwd=REPO,
            )
            self.assertEqual(generated.read_bytes(), MODULE.read_bytes())
        self.assertEqual(self.cli("--check")["status"], "checked")
        meta = self.cli("--list-modules")
        self.assertEqual(meta["match"], {"protocols": ["tcp"]})
        self.assertEqual(meta["dialect"], "sirius")
        self.assertEqual(meta.get("warnings", []), [])

    def test_wordpress_enqueue_output_shapes(self):
        base = f"http://127.0.0.1:{self.secondary.server_port}/subsite"
        # WP_Scripts::do_item via wp_get_script_tag and WP_Styles::do_item.
        html = document(
            f'<script src="{base}{PLUGIN}?ver=6.17.913&amp;token=PRIVATE_QUERY" id="enqueue-example-js"></script>\n'
            f"<link rel='stylesheet' id='enqueue-example-css' href='{base}{THEME}?ver=6.17.913' media='all' />\n"
        )
        self.assert_counts(self.target(html, headers=[
            ("Content-Type", "text/html; charset=UTF-8"),
            ("Set-Cookie", "sid=PRIVATE_COOKIE"),
        ]), 1, 1)

    def test_lexical_forms_and_first_attributes(self):
        secondary = f"127.0.0.1:{self.secondary.server_port}"
        html = document(
            '<base href="data:text/plain,PRIVATE_BASE">'
            f'<LINK REL="alternate\t StyleSheet" href=//{secondary}{PLUGIN}>'
            f'<script SRC="HTTPS://{secondary}{THEME}#PRIVATE_FRAGMENT" src="{PLUGIN}" type="module"></script>'
            f'<script type="" type="application/json" src="{PLUGIN.lstrip("/")}"></script>'
            f'<script src src="{PLUGIN}"></script>'
            f'<link rel="alternate" rel="stylesheet" href="{THEME}">'
            f'<link rel="stylesheet" href="/empty.css" HREF="{THEME}">'
            f'<script src="{PLUGIN}"></script>'
        )
        self.assert_counts(self.target(html), 3, 1)

    def test_decoys(self):
        fake_link = f"<link rel='stylesheet' href='{THEME}'>"
        html = document(
            f"<!-- {fake_link} -->"
            f"<script>const url = '{PLUGIN}'; const tag = \"{fake_link}\";</script>"
            f"<div data-attr=\"{fake_link}\">{PLUGIN} &lt;script src='{PLUGIN}'&gt;</div>"
            f"<template/><template><script src='{PLUGIN}'></script></template>{fake_link}</template>"
            + "".join(f"<{name}>{fake_link}</{name}>" for name in
                      ("style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript"))
            + f'<img src="{PLUGIN}"><link rel="preload" href="{THEME}">'
            f'<script data-src="{PLUGIN}" src="/safe.js#ignored{PLUGIN}"></script>'
            f'<link rel="stylesheet" href="/safe.css?v={THEME}">'
            f'<script type="application/json" src="{PLUGIN}"></script>'
            f'<script type="application/json" type="module" src="{PLUGIN}"></script>'
            f'<script src="ftp://127.0.0.1{PLUGIN}"></script>'
            f'<link rel="stylesheet" href="data:text/css,{THEME}">'
        )
        self.assert_counts(self.target(html), 0, 0)

    def test_ambiguous_or_incomplete_paths(self):
        urls = [
            "/wp-content/plugins/component",
            "/wp-content/themes/component/directory/",
            "/wp-content/plugins//file.js",
            "/prefix-wp-content/plugins/component/file.js",
            "/wp-content/plugins-directory/component/file.js",
            "/WP-content/plugins/component/file.js",
            f"http://{self.secondary.server_port}{PLUGIN.replace('/', '%2f', 1)}",
            f"/{PLUGIN.lstrip('/').replace('/', '%252f', 1)}",
            f"/{PLUGIN.lstrip('/').replace('/', '&#47;', 1)}",
            r"/wp-content\plugins\component\file.js",
            f"/prefix/..{PLUGIN}",
            f"/.{PLUGIN}",
            f"/%2e%2e{PLUGIN}",
            f"{PLUGIN}/..",
            f"https:{PLUGIN}",
            f"///{PLUGIN.lstrip('/')}",
            f"//127.0.0.1:bad{PLUGIN}",
            f"//127.0.0.256{PLUGIN}",
            f"//0x7f000001{PLUGIN}",
            f"//PRIVATE_USER:PRIVATE_PASSWORD@127.0.0.1{PLUGIN}",
            f"#fragment{PLUGIN}",
        ]
        html = document("".join(f'<script src="{url}"></script>' for url in urls))
        self.assert_counts(self.target(html), 0, 0)

    def test_incomplete_or_unsupported_responses(self):
        positive = f'<script src="{PLUGIN}"></script>'
        cases = [
            ("truncated_after_reference", document(positive + (" " * 16384)), {}, "incomplete_body"),
            ("truncated_before_reference", document((" " * 16384) + positive), {}, "incomplete_body"),
            ("unterminated_tag", positive + f'<link rel="stylesheet" href="{THEME}', {}, "unsupported_html"),
            ("unterminated_raw_text", document(positive) + "<textarea>", {}, "unsupported_html"),
            ("unterminated_comment", document("<!-- PRIVATE_COMMENT"), {}, "unsupported_html"),
            ("unbalanced_template", f"<template>{positive}", {}, "unsupported_html"),
            ("escaped_script", document("<script><!--<script></script>" + positive + "--></script>"), {}, "unsupported_html"),
            ("foreign_markup", document("<svg></svg>"), {}, "unsupported_html"),
            ("overlong_tag", document("<div id='" + "x" * 4200 + "'></div>"), {}, "unsupported_html"),
            ("token_limit", document("<br>" * 1050), {}, "unsupported_html"),
            ("empty", "", {}, "empty_body"),
            ("json", document(positive), {"headers": [("Content-Type", "application/json")]}, "unsupported_media_type"),
            ("incompatible_charset", document(positive), {"headers": [("Content-Type", "text/html; charset=utf-16")]}, "unsupported_media_type"),
            ("mixed_media_types", document(positive), {"headers": [("Content-Type", "text/html; charset=utf-8, text/plain")]}, "unsupported_media_type"),
            ("missing_media_type", document(positive), {"headers": []}, "unsupported_media_type"),
            ("non_200", document(positive), {"status": 404}, "non_200_status"),
            ("underfilled_length", document(positive), {"headers": [
                ("Content-Type", "text/html"), ("Content-Length", "16384"),
            ]}, "transport_error"),
        ]
        for label, html, kwargs, reason in cases:
            with self.subTest(case=label):
                self.assert_inconclusive(self.target(html, **kwargs), reason)

    def test_dense_supported_document(self):
        body = document("<br>" * 1000 + f'<script src="{PLUGIN}"></script>')
        body += " " * (16384 - len(body))
        self.assert_counts(self.target(body), 1, 0)

    def test_auth_and_redirect(self):
        html = document(f'<script src="{PLUGIN}"></script>')
        for status, name in ((401, "WWW-Authenticate"), (407, "Proxy-Authenticate")):
            with self.subTest(status=status):
                self.assert_inconclusive(self.target(html, status=status, headers=[
                    ("Content-Type", "text/html"), (name, 'Basic realm="PRIVATE_REALM"'),
                ]), "auth_required")
        for status in (301, 302, 307, 308):
            with self.subTest(status=status):
                location = f"http://127.0.0.1:{self.secondary.server_port}/PRIVATE_LOCATION"
                self.assert_inconclusive(self.target(html, status=status, headers=[
                    ("Content-Type", "text/html"), ("Location", location),
                ]), "redirect_not_followed")

    def test_dispatch(self):
        html = document(f'<script src="{PLUGIN}"></script>')
        for service, product in ((None, None), ("unknown", None), ("ssh", "openssh")):
            with self.subTest(service=service):
                data = self.target(html, service=service, product=product)
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")
                self.assert_counts(data, 1, 0)
        strict = {"dispatch_mode": "identity-filtered"}
        data = self.target(html, service="http-alt", args=strict)
        self.assertEqual(data["module"]["dispatch_mode"], "identity-filtered")
        self.assert_counts(data, 1, 0)
        for service in (None, "unknown", "ssh"):
            with self.subTest(strict_skip=service):
                self.target(html, service=service, args=strict, connects=0, record_status="skipped")
        self.target(html, service="http", args={"dispatch_mode": "disabled"}, connects=0, record_status="skipped")
        self.target(html, protocol="udp", connects=0, record_status="excluded")

    def test_argument_rejections(self):
        html = document(f'<script src="{PLUGIN}"></script>')
        for key, value in {
            "root": "/PRIVATE_PATH", "search-limit": "all", "type": "themes", "check-latest": True,
            "http-wordpress-enum.root": "/PRIVATE_PATH", "http-wordpress-enum.search-limit": 100,
            "http-wordpress-enum.type": "plugins", "http-wordpress-enum.check-latest": True,
            "headers": {"Authorization": "Bearer PRIVATE_TOKEN"}, "cookie": "PRIVATE_ARG_COOKIE",
            "path": "/PRIVATE_PATH", "method": "HEAD", "follow_redirects": True,
            "dispatch_mode": "PRIVATE_MODE", "skip_conflicting_product_at": 0,
        }.items():
            with self.subTest(argument=key):
                self.target(html, args={key: value}, connects=0, record_status="error")


if __name__ == "__main__":
    unittest.main(verbosity=2)
