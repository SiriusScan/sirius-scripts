#!/usr/bin/env python3
"""Loopback-only synthetic fixture test suite for scribe/http-devframework.lua.

Runs strictly against 127.0.0.1 ephemeral ports with zero external targets.
Supports SCRIBE_CLI env override (defaults to ../scribe-cli).
"""

from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True

TEST_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[2]
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-devframework.lua"
SPEC_PATH = TEST_DIR / "http-devframework.spec.lua"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


def reserve_closed_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class SyntheticHTTPServer:
    """Minimal raw-socket loopback HTTP/1.1 server with exact connection/request counting."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.connections = 0
        self.requests: list[dict] = []
        self._response: dict | None = None
        self._raw_payload: bytes | None = None
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(64)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def set_response(
        self,
        body: str | bytes = "",
        *,
        status: int = 200,
        reason: str = "OK",
        headers: list[tuple[str, str]] | None = None,
        raw_payload: bytes | None = None,
    ) -> None:
        with self.lock:
            self._raw_payload = raw_payload
            if raw_payload is None:
                self._response = {
                    "status": status,
                    "reason": reason,
                    "headers": list(headers) if headers is not None else [("Content-Type", "text/html; charset=utf-8")],
                    "body": body.encode("utf-8") if isinstance(body, str) else body,
                }
            else:
                self._response = None
            self.connections = 0
            self.requests.clear()

    def snapshot(self) -> tuple[int, list[dict]]:
        with self.lock:
            return self.connections, list(self.requests)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.connections += 1
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    return
                if not chunk:
                    return
                data += chunk
            head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
            lines = head.split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ")
            method = parts[0] if len(parts) > 0 else ""
            raw_target = parts[1] if len(parts) > 1 else ""
            version = parts[2] if len(parts) > 2 else ""
            headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append(
                    {"method": method, "path": raw_target, "version": version, "headers": headers}
                )
                resp = self._response
                raw_payload = self._raw_payload

            if raw_payload is not None:
                conn.sendall(raw_payload)
                return
            if resp is None:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return

            body_bytes: bytes = resp["body"]
            hdr_lines = [f"HTTP/1.1 {resp['status']} {resp['reason']}"]
            has_cl = False
            for name, val in resp["headers"]:
                if name.lower() == "content-length":
                    has_cl = True
                hdr_lines.append(f"{name}: {val}")
            if not has_cl:
                hdr_lines.append(f"Content-Length: {len(body_bytes)}")
            hdr_lines.append("Connection: close")
            payload = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1")
            if method != "HEAD":
                payload += body_bytes
            conn.sendall(payload)


class HttpDevframeworkScribeTest(unittest.TestCase):
    server: SyntheticHTTPServer
    secondary_server: SyntheticHTTPServer

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        cls.secondary_server = SyntheticHTTPServer()
        cls.secondary_server.start()
        cls.server = SyntheticHTTPServer()
        cls.server.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls.secondary_server.stop()

    def setUp(self) -> None:
        self.secondary_server.set_response(
            '<!doctype html><html><head><meta name="generator" content="WordPress 6.5"></head><body>SECRET_SECONDARY</body></html>'
        )
        self.server.set_response("<!doctype html><html><head></head><body>ok</body></html>")

    def run_scribe(self, extra_args: list[str], expect_rc: int = 0) -> tuple[str, str, list[dict]]:
        cmd = [
            str(SCRIBE_CLI),
            "--dialect",
            "sirius",
            "--script",
            str(SCRIPT_PATH),
            *extra_args,
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            expect_rc,
            f"unexpected rc={proc.returncode} for {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}",
        )
        records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        return proc.stdout, proc.stderr, records

    def run_against_target(
        self,
        *,
        host: str = "127.0.0.1",
        ip: str | None = None,
        script_args: dict | None = None,
        service: str | None = "http",
        product: str | None = None,
        state: str = "open",
        protocol: str = "tcp",
        port: int | None = None,
        extra_cli: list[str] | None = None,
        expect_rc: int = 0,
    ) -> tuple[dict, str, str, int, list[dict]]:
        cli = [
            "--host",
            host,
            "--port",
            str(self.server.port if port is None else port),
            "--protocol",
            protocol,
        ]
        if ip is not None:
            cli.extend(["--ip", ip])
        if service is not None:
            cli.extend(["--service", service])
        if product is not None:
            cli.extend(["--product", product])
        if state:
            cli.extend(["--state", state])
        if script_args is not None:
            cli.extend(["--args", json.dumps(script_args)])
        if extra_cli:
            cli.extend(extra_cli)
        stdout, stderr, records = self.run_scribe(cli, expect_rc=expect_rc)
        self.assertEqual(len(records), 1, f"expected 1 record, got {len(records)}: {stdout}")
        conns, reqs = self.server.snapshot()
        return records[0], stdout, stderr, conns, reqs

    def obs(self, rec: dict) -> dict:
        return rec["output"]["data"]["assessment"]["observations"]

    def assert_single_get_root(self, conns: int, reqs: list[dict]) -> None:
        self.assertEqual(conns, 1, f"expected 1 TCP connection, got {conns}")
        self.assertEqual(len(reqs), 1, f"expected 1 HTTP request, got {len(reqs)}")
        req = reqs[0]
        self.assertEqual(req["method"], "GET")
        self.assertEqual(req["path"], "/")
        self.assertEqual(req["version"], "HTTP/1.1")
        for forbidden_hdr in ("authorization", "proxy-authorization", "cookie", "x-api-key"):
            self.assertNotIn(forbidden_hdr, req["headers"])
        sec_conns, sec_reqs = self.secondary_server.snapshot()
        self.assertEqual(sec_conns, 0, f"secondary host must never be contacted (got {sec_conns} connects)")
        self.assertEqual(sec_reqs, [], f"secondary host must receive 0 requests (got {sec_reqs})")

    def assert_inventory_and_no_leaks(
        self,
        rec: dict,
        combined_text: str,
        forbidden_tokens: list[str] | None = None,
    ) -> None:
        if rec["status"] == "completed":
            self.assertEqual(rec["verdict"], "unknown")
            out = rec["output"]
            self.assertEqual(out.get("findings", []), [])
            data = out["data"]
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            # Runtime identity must never promote self-declared HTML meta generator to product/version.
            observed_id = data["identity"]["observed"]
            self.assertNotIn("product", observed_id)
            self.assertNotIn("version", observed_id)
            o = data["assessment"]["observations"]
            self.assertEqual(o["evidence_kind"], "self_declared_html_head_meta_generator")
            self.assertFalse(o["authoritative_runtime_identity"])
            self.assertFalse(o["credentials_sent"])
            self.assertFalse(o["crawled"])
            self.assertFalse(o["redirect_followed"])
            if "counts" in o:
                c = o["counts"]
                self.assertEqual(
                    c["head_generator_tags_total"],
                    c["allowlisted_head_generators"]
                    + c["unlisted_head_generators"]
                    + c["empty_head_generators"],
                )
                self.assertEqual(
                    c["inert_or_non_head_lookalikes"],
                    c["body_meta_generators"]
                    + c["template_generator_lookalikes"]
                    + c["comment_generator_lookalikes"]
                    + c["rawtext_generator_lookalikes"],
                )
                self.assertEqual(c["distinct_declared_families"], len(o.get("declared_families", [])))
        for token in forbidden_tokens or []:
            self.assertNotIn(token, combined_text, f"secret or omitted token {token!r} leaked in output")

    def test_01_composition_parity_check_and_list_modules(self) -> None:
        spec_text = SPEC_PATH.read_text(encoding="utf-8")
        expected = compose.compose_source(spec_text)
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(actual, expected, "composed scribe/http-devframework.lua must match compose.py byte-for-byte")

        _, _, check_recs = self.run_scribe(["--check"])
        self.assertEqual(len(check_recs), 1)
        self.assertEqual(check_recs[0]["status"], "checked")

        _, _, list_recs = self.run_scribe(["--list-modules"])
        self.assertEqual(len(list_recs), 1)
        meta = list_recs[0]
        self.assertEqual(meta["dialect"], "sirius")
        self.assertEqual(meta["match"], {"protocols": ["tcp"]})
        self.assertEqual(meta.get("warnings", []), [])

    def test_02_real_head_declarations_and_allowlist_behavior(self) -> None:
        # 1. Standard WordPress declaration with version and secrets in content & Set-Cookie
        html = (
            "<!doctype html><html><head>"
            '<meta charset="utf-8">'
            '<meta name="generator" content="WordPress 6.5.2; secret=SECRET_WP_TAIL">'
            "<title>Demo</title>"
            "</head><body><p>Welcome</p></body></html>"
        )
        self.server.set_response(
            html,
            headers=[
                ("Content-Type", "text/html; charset=utf-8"),
                ("Set-Cookie", "session=SECRET_COOKIE_VAL; HttpOnly"),
                ("X-Powered-By", "SECRET_POWERED_HDR"),
            ],
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assertEqual(rec["status"], "completed")
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["6.5.2", "SECRET_WP_TAIL", "SECRET_COOKIE_VAL", "SECRET_POWERED_HDR"]
        )
        self.assertEqual(rec["output"]["data"]["identity"]["observed"]["service"], "http")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        o = self.obs(rec)
        self.assertEqual(o["classification"], "declared_generator_observed")
        self.assertTrue(o["declared_generator_observed"])
        self.assertTrue(o["head_complete"])
        self.assertFalse(o["conflict_detected"])
        self.assertEqual(o["declared_families"], ["wordpress"])
        self.assertEqual(o["counts"]["allowlisted_head_generators"], 1)
        self.assertEqual(o["counts"]["distinct_declared_families"], 1)

        # 2. Allowlisted family coverage + syntax variations (case, entities, XHTML, unquoted, BOM, reversed attrs)
        allowlist_cases = [
            ("drupal", '<!doctype html><html><head><meta content="Drupal 10.3.7 (https://www.drupal.org)" name="Generator"></head></html>', ["10.3.7", "drupal.org"], "text/html"),
            ("joomla", '<!doctype html><html><head><META NAME="GENERATOR" CONTENT="&#74;oomla! - Open Source Content Management 4.4.1"></head></html>', ["4.4.1", "Open Source"], "text/html"),
            ("mediawiki", '<html><head><meta name=generator content="MediaWiki 1.41.0"></head></html>', ["1.41.0"], "text/html"),
            ("typo3", '<html><head><meta name="generator" content="TYPO3 CMS 12.4"></head></html>', ["12.4"], "text/html"),
            ("ghost", '<html><head><meta name="generator" content="Ghost 5.82"></head></html>', ["5.82"], "text/html"),
            ("moodle", '<html><head><meta name="generator" content="Moodle 4.3"></head></html>', ["4.3"], "text/html"),
            ("magento", '<html><head><meta name="generator" content="Magento 2.4.6"></head></html>', ["2.4.6"], "text/html"),
            ("prestashop", '<html><head><meta name="generator" content="PrestaShop 8.1"></head></html>', ["8.1"], "text/html"),
            ("shopify", '<html><head><meta name="generator" content="Shopify"></head></html>', [], "text/html"),
            ("wix", '<html><head><meta name="generator" content="Wix.com Website Builder"></head></html>', ["Website Builder"], "text/html"),
            ("squarespace", '<html><head><meta name="generator" content="Squarespace"></head></html>', [], "text/html"),
            ("hugo", '\ufeff<!doctype html><html><meta name="generator" content="Hugo 0.124.1"><h1>Implicit Head</h1></html>', ["0.124.1"], "text/html"),
            ("jekyll", '<html><head><meta name=\'generator\' content=\'Jekyll v4.3.3\' /></head></html>', ["4.3.3"], "application/xhtml+xml"),
            ("gatsby", '<html><head><meta name="generator" content="Gatsby 5.13.3"></head></html>', ["5.13.3"], "text/html"),
            ("nextjs", '<html><head><meta name="generator" content="Next.js 14.1.0"></head></html>', ["14.1.0"], "text/html"),
            ("nuxt", '<html><head><meta name="generator" content="Nuxt.js 3.11.0"></head></html>', ["3.11.0"], "text/html"),
            ("astro", '<html><head><meta name="generator" content="Astro v4.5.0"></head></html>', ["4.5.0"], "text/html"),
            ("eleventy", '<html><head><meta name="generator" content="Eleventy v2.0.1"></head></html>', ["2.0.1"], "text/html"),
            ("docusaurus", '<html><head><meta name="generator" content="Docusaurus v3.1.1"></head></html>', ["3.1.1"], "text/html"),
            ("mkdocs", '<html><head><meta name="generator" content="mkdocs-1.5.3"></head></html>', ["1.5.3"], "text/html"),
            ("sphinx", '<html><head><meta name="generator" content="Sphinx 7.2.6"></head></html>', ["7.2.6"], "text/html"),
        ]
        for expected_fam, doc, omitted, ct in allowlist_cases:
            with self.subTest(family=expected_fam):
                self.server.set_response(doc, headers=[("Content-Type", ct)])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, omitted)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
                self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
                o = self.obs(rec)
                self.assertEqual(o["classification"], "declared_generator_observed")
                self.assertTrue(o["head_complete"])
                self.assertEqual(o["declared_families"], [expected_fam])

        # 3. Duplicate consistent family declarations do not conflict
        dup_html = (
            '<!doctype html><html><head>'
            '<meta name="generator" content="WordPress 6.5.1">'
            '<meta name="generator" content="WordPress.com">'
            '</head><body></body></html>'
        )
        self.server.set_response(dup_html)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["6.5.1"])
        o = self.obs(rec)
        self.assertEqual(o["classification"], "declared_generator_observed")
        self.assertFalse(o["conflict_detected"])
        self.assertEqual(o["declared_families"], ["wordpress"])
        self.assertEqual(o["counts"]["allowlisted_head_generators"], 2)

        # 4. >16 KiB body where </head> closed early -> head_complete=True, high confidence
        big_body_html = (
            '<!doctype html><html><head><meta name="generator" content="Hugo 0.125.0"></head>'
            + "<body>"
            + ("x" * 20000)
            + "</body></html>"
        )
        self.server.set_response(big_body_html)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["0.125.0"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        o = self.obs(rec)
        self.assertTrue(o["body_truncated"])
        self.assertTrue(o["head_complete"])
        self.assertEqual(o["classification"], "declared_generator_observed")
        self.assertEqual(o["declared_families"], ["hugo"])

        # 5. Missing Content-Type with valid HTML markup -> medium confidence
        self.server.set_response(
            '<!doctype html><html><head><meta name="generator" content="Jekyll v4.3.3"></head></html>',
            headers=[],
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["4.3.3"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "medium")
        o = self.obs(rec)
        self.assertEqual(o["media_type_category"], "missing")
        self.assertEqual(o["declared_families"], ["jekyll"])

    def test_03_absent_unlisted_and_conflicting_declarations(self) -> None:
        # 1. Truly absent (non-generator meta tags, http-equiv/property non-matches)
        absent_html = (
            '<!doctype html><html><head>'
            '<meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width">'
            '<meta name="description" content="WordPress Drupal Hugo site">'
            '<meta http-equiv="generator" content="WordPress 6.5">'
            '<meta property="generator" content="Drupal 10">'
            '<meta name="generator-version" content="WordPress 6.5">'
            '</head><body><p>Plain page</p></body></html>'
        )
        self.server.set_response(absent_html)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        o = self.obs(rec)
        self.assertEqual(o["classification"], "no_declared_generator")
        self.assertFalse(o["declared_generator_observed"])
        self.assertTrue(o["head_complete"])
        self.assertNotIn("declared_families", o)
        self.assertEqual(o["counts"]["inert_or_non_head_lookalikes"], 0)
        self.assertEqual(o["counts"]["head_generator_tags_total"], 0)

        # 2. Explicit unlisted / arbitrary generator strings omitted (no guessing)
        unlisted_cases = [
            ("custom_secret", "AcmeInternalCMS 9.8.7 secret=SECRET_CUSTOM_GEN", ["AcmeInternalCMS", "9.8.7", "SECRET_CUSTOM_GEN"]),
            ("prefix_no_boundary", "WordPressPlus 2.0", ["WordPressPlus", "2.0"]),
            ("prose_no_guessing", "Powered by WordPress 6.5", ["Powered by", "6.5"]),
            ("negated_prose", "Built without Drupal 10.3.7", ["Built without", "10.3.7"]),
            ("next_without_js", "Next Generation Builder 1.0", ["Next Generation", "1.0"]),
        ]
        for label, content_val, forbidden in unlisted_cases:
            with self.subTest(unlisted=label):
                doc = f'<!doctype html><html><head><meta name="generator" content="{content_val}"></head></html>'
                self.server.set_response(doc)
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
                o = self.obs(rec)
                self.assertEqual(o["classification"], "unlisted_declared_generator")
                self.assertFalse(o["declared_generator_observed"])
                self.assertNotIn("declared_families", o)
                self.assertEqual(o["counts"]["unlisted_head_generators"], 1)

        # 3. Conflicting declarations: two distinct allowlisted families
        conflict_two = (
            '<!doctype html><html><head>'
            '<meta name="generator" content="WordPress 6.5.2">'
            '<meta name="generator" content="Drupal 10.2">'
            '</head></html>'
        )
        self.server.set_response(conflict_two)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["6.5.2", "10.2"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "low")
        o = self.obs(rec)
        self.assertEqual(o["classification"], "conflicting_declared_generators")
        self.assertTrue(o["conflict_detected"])
        self.assertEqual(o["declared_families"], ["drupal", "wordpress"])

        # 4. Conflicting declarations: allowlisted + unlisted in <head>
        conflict_mixed = (
            '<!doctype html><html><head>'
            '<meta name="generator" content="WordPress 6.5">'
            '<meta name="generator" content="SecretCustomTool 3.1">'
            '</head></html>'
        )
        self.server.set_response(conflict_mixed)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SecretCustomTool", "3.1", "6.5"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertEqual(o["classification"], "conflicting_declared_generators")
        self.assertTrue(o["conflict_detected"])
        self.assertEqual(o["declared_families"], ["wordpress"])
        self.assertEqual(o["counts"]["unlisted_head_generators"], 1)

        # 5. Conflicting declarations in a single meta tag
        conflict_single = '<!doctype html><html><head><meta name="generator" content="WordPress 6.5, Hugo 0.124"></head></html>'
        self.server.set_response(conflict_single)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["6.5", "0.124"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertEqual(o["classification"], "conflicting_declared_generators")
        self.assertTrue(o["conflict_detected"])
        self.assertEqual(o["declared_families"], ["hugo", "wordpress"])
        self.assertIn("single_tag_conflicting_families", o.get("diagnostics", []))

    def test_04_lookalikes_in_body_comments_rawtext_template_and_attrs(self) -> None:
        lookalike_cases = [
            (
                "body_after_head",
                '<!doctype html><html><head><title>Hi</title></head><body><meta name="generator" content="WordPress 6.5"></body></html>',
                "body_meta_generators",
            ),
            (
                "body_implicit_div",
                '<!doctype html><html><div><meta name="generator" content="Drupal 10"></div></html>',
                "body_meta_generators",
            ),
            (
                "body_implicit_text",
                '<!doctype html><html>Hello<meta name="generator" content="Hugo 0.124"></html>',
                "body_meta_generators",
            ),
            (
                "spoofed_second_head_in_body",
                '<!doctype html><html><head></head><body><head><meta name="generator" content="WordPress 6.5"></head></body></html>',
                "body_meta_generators",
            ),
            (
                "html_comment_in_head",
                '<!doctype html><html><head><!-- <meta name="generator" content="WordPress 6.5"> --></head><body>ok</body></html>',
                "comment_generator_lookalikes",
            ),
            (
                "cdata_in_head",
                '<!doctype html><html><head><![CDATA[ <meta name="generator" content="Drupal 10"> ]]></head><body>ok</body></html>',
                "comment_generator_lookalikes",
            ),
            (
                "script_rawtext_in_head",
                '<!doctype html><html><head><script>var s = \'<meta name="generator" content="WordPress 6.5">\';</script></head><body>ok</body></html>',
                "rawtext_generator_lookalikes",
            ),
            (
                "style_rawtext_in_head",
                '<!doctype html><html><head><style>/* <meta name="generator" content="Joomla! 4.4"> */</style></head><body>ok</body></html>',
                "rawtext_generator_lookalikes",
            ),
            (
                "title_rcdata_in_head",
                '<!doctype html><html><head><title><meta name="generator" content="Ghost 5.8"></title></head><body>ok</body></html>',
                "rawtext_generator_lookalikes",
            ),
            (
                "noscript_in_head",
                '<!doctype html><html><head><noscript><meta name="generator" content="MediaWiki 1.41"></noscript></head><body>ok</body></html>',
                "rawtext_generator_lookalikes",
            ),
            (
                "textarea_in_body",
                '<!doctype html><html><head></head><body><textarea><meta name="generator" content="Astro 4.5"></textarea></body></html>',
                "rawtext_generator_lookalikes",
            ),
            (
                "template_inert_in_head",
                '<!doctype html><html><head><template><!-- </template> --><script>let s="</template>"</script>'
                '<span title="</template>"></span><template><meta name="generator" content="WordPress 6.5"></template></template></head><body>ok</body></html>',
                "template_generator_lookalikes",
            ),
        ]
        for label, doc, counter_field in lookalike_cases:
            with self.subTest(lookalike=label):
                self.server.set_response(doc)
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
                o = self.obs(rec)
                self.assertEqual(o["classification"], "inert_or_non_head_generator_only")
                self.assertFalse(o["declared_generator_observed"])
                self.assertNotIn("declared_families", o)
                self.assertGreaterEqual(o["counts"][counter_field], 1)
                self.assertGreaterEqual(o["counts"]["inert_or_non_head_lookalikes"], 1)

        # Lookalikes inside quoted attribute values and HTML-escaped text must not match
        attr_and_escaped = (
            '<!doctype html><html><head>'
            '<meta name="description" content=\'<meta name="generator" content="WordPress 6.5">\'>'
            '</head><body>&lt;meta name="generator" content="Drupal 10"&gt;</body></html>'
        )
        self.server.set_response(attr_and_escaped)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err)
        self.assertEqual(self.obs(rec)["classification"], "no_declared_generator")

        # Real <head> declaration + body/comment/script lookalikes for OTHER families -> no false conflict
        mixed_real_and_lookalikes = (
            '<!doctype html><html><head>'
            '<!-- <meta name="generator" content="WordPress 6.5"> -->'
            '<script>var x = \'<meta name="generator" content="Drupal 10">\';</script>'
            '<meta name="generator" content="Hugo 0.124.1">'
            '</head><body><meta name="generator" content="Joomla! 4.4"></body></html>'
        )
        self.server.set_response(mixed_real_and_lookalikes)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["0.124.1", "6.5", "4.4"])
        o = self.obs(rec)
        self.assertEqual(o["classification"], "declared_generator_observed")
        self.assertFalse(o["conflict_detected"])
        self.assertEqual(o["declared_families"], ["hugo"])
        self.assertEqual(o["counts"]["comment_generator_lookalikes"], 1)
        self.assertEqual(o["counts"]["rawtext_generator_lookalikes"], 1)
        self.assertEqual(o["counts"]["body_meta_generators"], 1)

    def test_05_malformed_and_truncated_cases(self) -> None:
        # 1. Missing / empty / whitespace content attribute -> partial_or_malformed_generator
        for label, doc in (
            ("missing_content", '<!doctype html><html><head><meta name="generator"></head></html>'),
            ("empty_content", '<!doctype html><html><head><meta name="generator" content=""></head></html>'),
            ("whitespace_content", '<!doctype html><html><head><meta name="generator" content="   \t "></head></html>'),
        ):
            with self.subTest(partial=label):
                self.server.set_response(doc)
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                o = self.obs(rec)
                self.assertEqual(o["classification"], "partial_or_malformed_generator")
                self.assertEqual(o["counts"]["empty_head_generators"], 1)

        # 2. Allowlisted declaration + empty generator tag -> declared_generator_observed_partial
        self.server.set_response(
            '<!doctype html><html><head><meta name="generator" content="WordPress 6.5"><meta name="generator" content=""></head></html>'
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["6.5"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "medium")
        o = self.obs(rec)
        self.assertEqual(o["classification"], "declared_generator_observed_partial")
        self.assertEqual(o["declared_families"], ["wordpress"])
        self.assertEqual(o["counts"]["empty_head_generators"], 1)

        # 3. Unclosed <meta> tag in <head> (malformed EOF) -> partial_or_malformed_generator
        self.server.set_response('<!doctype html><html><head><meta name="generator" content="WordPress SECRET_UNCLOSED')
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_UNCLOSED"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertEqual(o["classification"], "partial_or_malformed_generator")
        self.assertFalse(o["head_complete"])
        self.assertEqual(o["counts"]["malformed_head_meta_tags"], 1)

        # 4. Unclosed comment or <style> in <head> (small non-truncated response) -> malformed_head_inconclusive
        for label, doc in (
            ("unclosed_comment", '<!doctype html><html><head><!-- unclosed <meta name="generator" content="WordPress">'),
            ("unclosed_style", '<!doctype html><html><head><style>body { color: red; '),
        ):
            with self.subTest(malformed=label):
                self.server.set_response(doc)
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                o = self.obs(rec)
                self.assertEqual(o["classification"], "malformed_head_inconclusive")
                self.assertFalse(o["head_complete"])

        # 5. >16 KiB <head> with generator AFTER 16 KiB -> truncated_head_inconclusive
        pad = "<!-- " + ("a" * 16500) + " -->"
        html_after = f'<!doctype html><html><head>{pad}<meta name="generator" content="WordPress 6.5.2"></head><body>ok</body></html>'
        self.assertGreater(len(html_after), 16384)
        self.server.set_response(html_after)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["6.5.2"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertTrue(o["body_truncated"])
        self.assertFalse(o["head_complete"])
        self.assertFalse(o["declared_generator_observed"])
        self.assertEqual(o["classification"], "truncated_head_inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "head_truncated")

        # 6. >16 KiB <head> with generator BEFORE 16 KiB (</head> past 16 KiB) -> declared_generator_observed_partial
        html_before = (
            '<!doctype html><html><head><meta name="generator" content="Drupal 10.2">'
            + "<style>"
            + ("x" * 17000)
            + "</style></head><body>ok</body></html>"
        )
        self.server.set_response(html_before)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["10.2"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "medium")
        o = self.obs(rec)
        self.assertTrue(o["body_truncated"])
        self.assertFalse(o["head_complete"])
        self.assertTrue(o["declared_generator_observed"])
        self.assertEqual(o["classification"], "declared_generator_observed_partial")
        self.assertEqual(o["declared_families"], ["drupal"])

        # 7. <meta name="generator"> cut off across 16384-byte boundary -> inconclusive
        prefix = "<!doctype html><html><head><!-- " + ("p" * (16384 - 60)) + " -->"
        html_cutoff = prefix + '<meta name="generator" content="WordPress 6.5.2 SECRET_CUTOFF"></head></html>'
        self.server.set_response(html_cutoff)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_CUTOFF", "6.5.2"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertTrue(o["body_truncated"])
        self.assertFalse(o["head_complete"])
        self.assertEqual(o["counts"]["malformed_head_meta_tags"], 1)

        # 8. Bounded parser limits: >256 <meta> tags in <head> and dense tags stay within CPU/memory budget
        many_metas = '<!doctype html><html><head>' + ('<meta name="x" content="y">' * 270) + '</head></html>'
        self.assertLess(len(many_metas), 16384)
        self.server.set_response(many_metas)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertFalse(o["head_complete"])
        self.assertEqual(o["counts"]["head_meta_tags_total"], 256)
        self.assertIn("head_meta_limit_reached", o.get("diagnostics", []))

        dense_head = "<!doctype html><html><head>" + ("<!>" * 4200) + "</head></html>"
        self.assertLess(len(dense_head), 16384)
        self.server.set_response(dense_head)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertFalse(o["head_complete"])
        self.assertIn("scan_token_limit_reached", o.get("diagnostics", []))

    def test_06_auth_redirect_non200_nonhtml_and_transport_errors(self) -> None:
        # 1. Redirects must never be followed and must not contact secondary server or leak Location secrets
        for code in (301, 302, 307, 308):
            with self.subTest(redirect=code):
                self.server.set_response(
                    '<!doctype html><html><head><meta name="generator" content="WordPress 6.5"></head></html>',
                    status=code,
                    reason="Redirect",
                    headers=[
                        ("Location", f"http://127.0.0.1:{self.secondary_server.port}/next?token=SECRET_LOC_{code}"),
                        ("Content-Type", "text/html"),
                    ],
                )
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, [f"SECRET_LOC_{code}", "SECRET_SECONDARY"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                o = self.obs(rec)
                self.assertEqual(o["classification"], "redirect_not_followed")
                self.assertFalse(o["declared_generator_observed"])

        # 2. Auth challenges (401, 407) -> inconclusive, no credentials sent, realm omitted
        for code, hdr_name in ((401, "WWW-Authenticate"), (407, "Proxy-Authenticate")):
            with self.subTest(auth=code):
                self.server.set_response(
                    '<!doctype html><html><head><meta name="generator" content="WordPress 6.5"></head></html>',
                    status=code,
                    reason="Auth Required",
                    headers=[
                        (hdr_name, f'Basic realm="SECRET_REALM_{code}"'),
                        ("Content-Type", "text/html"),
                    ],
                )
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, [f"SECRET_REALM_{code}"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(self.obs(rec)["classification"], "auth_required")

        # 3. Non-200 status (403, 404, 500) -> inconclusive even if error page has generator tag
        for code in (403, 404, 500):
            with self.subTest(non200=code):
                self.server.set_response(
                    '<!doctype html><html><head><meta name="generator" content="WordPress 6.5"></head></html>',
                    status=code,
                    reason="Error",
                )
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(self.obs(rec)["classification"], "non_200_status")

        # 4. Non-HTML Content-Type, empty body, binary body, missing CT without HTML hints
        non_html_cases = [
            ("json", '{"html":"<meta name=\\"generator\\" content=\\"WordPress\\">"}', [("Content-Type", "application/json")], "non_html_content_type"),
            ("plain", '<meta name="generator" content="WordPress 6.5">', [("Content-Type", "text/plain")], "non_html_content_type"),
            ("empty", "", [("Content-Type", "text/html")], "empty_body"),
            ("binary_nul", b"\x00\x01\x02SECRET_BIN_DATA", [("Content-Type", "text/html")], "binary_body"),
            ("missing_ct_plain", "just plain status text SECRET_PLAIN", [], "non_html_content_type"),
        ]
        for label, body, hdrs, exp_cls in non_html_cases:
            with self.subTest(non_html=label):
                self.server.set_response(body, headers=hdrs)
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_BIN_DATA", "SECRET_PLAIN"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(self.obs(rec)["classification"], exp_cls)

        # 5. Transport errors: raw non-HTTP banner, non-UTF-8 bytes, and closed TCP port
        self.server.set_response(raw_payload=b"SSH-2.0-OpenSSH_9.6_SECRET_BANNER\r\n")
        rec, out, err, conns, _ = self.run_against_target()
        self.assertEqual(conns, 1)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_BANNER", "OpenSSH_9.6"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(rec)["classification"], "unavailable")

        self.server.set_response(b"\x89PNG\r\n\x1a\n\x00\x00SECRET_PNG_BIN", headers=[("Content-Type", "text/html")])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_PNG_BIN"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")

        closed_port = reserve_closed_tcp_port()
        rec, _, _, _, _ = self.run_against_target(port=closed_port)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(rec["output"]["data"]["io"]["requests_attempted"], 1)

    def test_07_unfamiliar_off_port_conflicting_and_facts_confidence(self) -> None:
        pos_html = '<!doctype html><html><head><meta name="generator" content="Drupal 10.3.1"></head><body>ok</body></html>'
        for label, svc, prod, extra in (
            ("missing_service", "", None, []),
            ("unknown_service", "unknown", None, []),
            ("conflicting_ssh", "ssh", "openssh", []),
            ("strict_id_flag", "ssh", "openssh", ["--strict-identification"]),
        ):
            with self.subTest(label=label):
                self.server.set_response(pos_html)
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, product=prod, extra_cli=extra
                )
                self.assertEqual(rec["status"], "completed")
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, ["10.3.1"])
                o = self.obs(rec)
                self.assertEqual(o["classification"], "declared_generator_observed")
                self.assertEqual(o["declared_families"], ["drupal"])

        closed_port = reserve_closed_tcp_port()
        self.server.set_response(pos_html)
        facts = [
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "http",
                "product": "nginx",
                "confidence": 0.95,
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "",
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "ssh",
                "product": "openssh",
                "confidence": 0.99,
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": closed_port,
                "protocol": "tcp",
                "service": "http",
                "state": "open",
            },
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            facts_file = pathlib.Path(tmpdir) / "facts.json"
            facts_file.write_text(json.dumps(facts), encoding="utf-8")
            out, err, records = self.run_scribe(
                ["--facts", str(facts_file), "--args", json.dumps({"skip_conflicting_product_at": 0.9})]
            )
        self.assertEqual(len(records), 4)
        conns, reqs = self.server.snapshot()
        self.assertEqual(conns, 3)
        self.assertEqual(len(reqs), 3)
        for req in reqs:
            self.assertEqual(req["method"], "GET")
            self.assertEqual(req["path"], "/")
            self.assertEqual(req["version"], "HTTP/1.1")
        by_key = {(r["target"]["port"], r["target"].get("service", "")): r for r in records}
        for svc in ("http", "", "ssh"):
            r = by_key[(self.server.port, svc)]
            self.assertEqual(r["status"], "completed")
            self.assert_inventory_and_no_leaks(r, out + err, ["10.3.1"])
            self.assertEqual(self.obs(r)["declared_families"], ["drupal"])
        if "confidence" in SCRIBE_CLI.name:
            self.assertAlmostEqual(
                by_key[(self.server.port, "http")]["output"]["data"]["identity"]["supplied"]["confidence"],
                0.95,
            )
        refused = by_key[(closed_port, "http")]
        self.assertEqual(refused["status"], "completed")
        self.assertEqual(self.obs(refused)["classification"], "unavailable")

    def test_08_zero_wire_guards_and_invalid_args(self) -> None:
        pos_html = '<!doctype html><html><head><meta name="generator" content="WordPress 6.5 SECRET_GUARD"></head></html>'

        # 1. dispatch_mode = "disabled" -> zero connects
        self.server.set_response(pos_html)
        rec, out, err, conns, reqs = self.run_against_target(script_args={"dispatch_mode": "disabled"})
        self.assertEqual(rec["status"], "skipped")
        self.assertEqual(conns, 0)
        self.assertEqual(reqs, [])
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_GUARD"])

        # 2. dispatch_mode = "identity-filtered" with missing/unknown/mismatched service -> zero connects
        for label, svc in (("missing", ""), ("unknown", "unknown"), ("mismatch", "ssh")):
            with self.subTest(strict_skip=label):
                self.server.set_response(pos_html)
                rec, _, _, conns, reqs = self.run_against_target(
                    service=svc, script_args={"dispatch_mode": "identity-filtered"}
                )
                self.assertEqual(rec["status"], "skipped")
                self.assertEqual(conns, 0)
                self.assertEqual(reqs, [])

        # 3. dispatch_mode = "identity-filtered" with matching HTTP service -> runs 1 fixed GET /
        for svc in ("http", "https", "http-alt"):
            with self.subTest(strict_allow=svc):
                self.server.set_response(pos_html)
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, script_args={"dispatch_mode": "identity-filtered"}
                )
                self.assertEqual(rec["status"], "completed")
                self.assert_single_get_root(conns, reqs)
                self.assertEqual(rec["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")
                self.assertEqual(self.obs(rec)["declared_families"], ["wordpress"])
                self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_GUARD", "6.5"])

        # 4. Non-runnable states, UDP, port 0 -> zero connects
        for label, kwargs in (
            ("closed_state", {"state": "closed"}),
            ("filtered_state", {"state": "filtered"}),
            ("udp_transport", {"protocol": "udp"}),
            ("port_zero", {"port": 0}),
        ):
            with self.subTest(guard_skip=label):
                self.server.set_response(pos_html)
                rec, _, _, conns, reqs = self.run_against_target(**kwargs)
                self.assertIn(rec["status"], ("skipped", "excluded"))
                self.assertEqual(conns, 0)
                self.assertEqual(reqs, [])

        # 5. Disallowed legacy NSE / active / user-Lua / credential args -> error, zero connects, secrets omitted
        bad_args_cases = [
            ("rapid", {"rapid": True}),
            ("fingerprintfile", {"fingerprintfile": "/tmp/evil_SECRET_LUA.lua"}),
            ("path_arg", {"path": "/admin/"}),
            ("url_arg", {"url": "/wp-login.php"}),
            ("method_arg", {"method": "HEAD"}),
            ("maxdepth", {"maxdepth": 2}),
            ("maxpagecount", {"maxpagecount": 40}),
            ("follow_redirects", {"follow_redirects": True}),
            ("headers_arg", {"headers": {"Authorization": "Bearer SECRET_ARG_TOKEN"}}),
            ("cookie_arg", {"cookie": "sid=SECRET_ARG_COOKIE"}),
            ("bad_cutoff", {"skip_conflicting_product_at": 0}),
        ]
        for label, bad_args in bad_args_cases:
            with self.subTest(bad_arg=label):
                self.server.set_response(pos_html)
                rec, out, err, conns, reqs = self.run_against_target(script_args=bad_args, expect_rc=1)
                self.assertEqual(rec["status"], "error")
                self.assertEqual(conns, 0)
                self.assertEqual(reqs, [])
                self.assert_inventory_and_no_leaks(
                    rec, out + err, ["SECRET_ARG_TOKEN", "SECRET_ARG_COOKIE", "SECRET_LUA", "SECRET_GUARD"]
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
