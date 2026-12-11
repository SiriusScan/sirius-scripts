#!/usr/bin/env python3
"""Loopback-only synthetic fixture test suite for scribe/http-referer-checker.lua.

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
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-referer-checker.lua"
SPEC_PATH = TEST_DIR / "http-referer-checker.spec.lua"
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

    def reset_counts(self) -> None:
        with self.lock:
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


class HttpRefererCheckerScribeTest(unittest.TestCase):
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
        self.secondary_server.set_response("/* SECRET_SECONDARY_JS */", headers=[("Content-Type", "application/javascript")])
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

    def assert_inventory_and_no_leaks(self, rec: dict, combined_text: str, forbidden_tokens: list[str]) -> None:
        if rec["status"] == "completed":
            self.assertEqual(rec["verdict"], "unknown")
            out = rec["output"]
            self.assertEqual(out.get("findings", []), [])
            data = out["data"]
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            o = data["assessment"]["observations"]
            self.assertFalse(o["credentials_sent"])
            self.assertFalse(o["crawled"])
            self.assertFalse(o["referenced_resources_contacted"])
            self.assertFalse(o["redirect_followed"])
            if "counts" in o:
                c = o["counts"]
                self.assertEqual(
                    c["script_tags_total"],
                    c["inline_scripts"] + c["non_js_type_src_refs"] + c["script_src_total"],
                )
                self.assertEqual(
                    c["script_src_total"],
                    c["external_script_refs"]
                    + c["same_origin_script_refs"]
                    + c["non_http_scheme_refs"]
                    + c["empty_src_refs"]
                    + c["ambiguous_src_refs"]
                    + c["malformed_src_refs"],
                )
                self.assertEqual(
                    c["external_script_refs"],
                    c["external_cross_host"]
                    + c["external_same_host_cross_scheme"]
                    + c["external_same_host_cross_port"],
                )
                self.assertEqual(
                    c["external_script_refs"],
                    c["external_http_refs"] + c["external_https_refs"],
                )
        for token in forbidden_tokens:
            self.assertNotIn(token, combined_text, f"leaked forbidden token {token!r} in output/logs")

    def test_01_reproducible_composition_and_cli_checks(self) -> None:
        spec_source = SPEC_PATH.read_text(encoding="utf-8")
        expected = compose.compose_source(spec_source)
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(actual, expected, "scribe/http-referer-checker.lua differs from compose.py output")

        _, _, check_recs = self.run_scribe(["--check"])
        self.assertEqual(len(check_recs), 1)
        self.assertEqual(check_recs[0]["status"], "checked")

        _, _, list_recs = self.run_scribe(["--list-modules"])
        self.assertEqual(len(list_recs), 1)
        meta = list_recs[0]
        self.assertEqual(meta["dialect"], "sirius")
        self.assertEqual(meta["match"], {"protocols": ["tcp"]})
        self.assertEqual(meta.get("warnings", []), [])

    def test_02_positive_external_scripts_origin_base_and_no_contact(self) -> None:
        sec_port = self.secondary_server.port
        # 1. Mixed external (absolute, scheme-relative, cross-port, cross-scheme) + same-origin + inline + links (never crawled/contacted)
        html = f"""<!DOCTYPE html>
<html>
<head>
  <title>Landing</title>
  <link rel="stylesheet" href="http://127.0.0.1:{sec_port}/SECRET_CSS_PATH.css">
  <script src="https://cdn-one.example.test/js/SECRET_APP_1.js?token=SECRET_Q1"></script>
  <script async defer src="https://cdn-one.example.test/js/SECRET_APP_2.js"></script>
  <script type="module" src="//cdn-two.example.test/mod/SECRET_MOD.mjs"></script>
  <script src="http://127.0.0.1:{sec_port}/SECRET_SECONDARY_SCRIPT.js"></script>
  <script src="https://127.0.0.1:{self.server.port}/SECRET_CROSS_SCHEME.js"></script>
  <script data-expr="x > y" src="&#x68;ttps://cdn-three.example.test/ent/SECRET_ENT.js?a=1&amp;b=2"></script>
  <script src="/static/SECRET_LOCAL_REL.js"></script>
  <script src="http://127.0.0.1:{self.server.port}/static/SECRET_LOCAL_ABS.js"></script>
  <script>var secret = "SECRET_INLINE_VAR";</script>
</head>
<body>
  <a href="/crawl-me-not">Internal Link</a>
  <a href="http://127.0.0.1:{sec_port}/external-page">External Link</a>
</body>
</html>"""
        self.server.set_response(
            html,
            headers=[
                ("Content-Type", "text/html; charset=utf-8"),
                ("Set-Cookie", "sid=SECRET_COOKIE_POS1; HttpOnly"),
            ],
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "cdn-one.example.test",
                "cdn-two.example.test",
                "cdn-three.example.test",
                "SECRET_APP_1",
                "SECRET_APP_2",
                "SECRET_Q1",
                "SECRET_MOD",
                "SECRET_SECONDARY_SCRIPT",
                "SECRET_CROSS_SCHEME",
                "SECRET_ENT",
                "SECRET_LOCAL_REL",
                "SECRET_LOCAL_ABS",
                "SECRET_INLINE_VAR",
                "SECRET_COOKIE_POS1",
                "SECRET_CSS_PATH",
                "crawl-me-not",
            ],
        )
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        o = self.obs(rec)
        self.assertEqual(o["classification"], "external_scripts_observed")
        self.assertTrue(o["external_scripts_observed"])
        self.assertTrue(o["counts_complete"])
        self.assertFalse(o["base_href_present"])
        c = o["counts"]
        self.assertEqual(c["script_tags_total"], 9)
        self.assertEqual(c["inline_scripts"], 1)
        self.assertEqual(c["script_src_total"], 8)
        self.assertEqual(c["external_script_refs"], 6)
        self.assertEqual(c["distinct_external_origins"], 5)
        self.assertEqual(c["external_cross_host"], 4)
        self.assertEqual(c["external_same_host_cross_port"], 1)
        self.assertEqual(c["external_same_host_cross_scheme"], 1)
        self.assertEqual(c["external_https_refs"], 4)
        self.assertEqual(c["external_http_refs"], 2)
        self.assertEqual(c["same_origin_script_refs"], 2)
        self.assertEqual(c["absolute_refs"], 6)
        self.assertEqual(c["scheme_relative_refs"], 1)
        self.assertEqual(c["relative_refs"], 1)

        # 2. <base href> semantics: <base target> without href ignored; first <base href> wins; second ignored;
        # scheme-relative //same-host:<port> under https:// <base> inherits https (cross-scheme!)
        html_base = f"""<!doctype html>
<html><head>
  <base target="_blank">
  <base href="https://127.0.0.1:{sec_port}/SECRET_BASE_DIR/">
  <base href="http://127.0.0.1:{self.server.port}/ignored-second-base/">
  <script src="SECRET_REL_VIA_BASE.js"></script>
  <script src="/SECRET_ROOT_VIA_BASE.js"></script>
  <script src="//127.0.0.1:{self.server.port}/SECRET_INHERITED_HTTPS.js"></script>
  <script src="http://127.0.0.1:{self.server.port}/local-abs.js"></script>
</head><body></body></html>"""
        self.server.set_response(html_base)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            ["SECRET_BASE_DIR", "SECRET_REL_VIA_BASE", "SECRET_ROOT_VIA_BASE", "SECRET_INHERITED_HTTPS", "local-abs.js"],
        )
        o = self.obs(rec)
        self.assertTrue(o["base_href_present"])
        self.assertEqual(o["base_origin_relation"], "external_same_host_cross_scheme")
        self.assertTrue(o["external_scripts_observed"])
        self.assertEqual(o["counts"]["external_script_refs"], 3)
        self.assertEqual(o["counts"]["base_resolved_external_refs"], 2)
        self.assertEqual(o["counts"]["external_same_host_cross_scheme"], 3)
        self.assertEqual(o["counts"]["same_origin_script_refs"], 1)
        self.assertEqual(o["counts"]["distinct_external_origins"], 2)

        # 3. Logical host (--host app.example.test --ip 127.0.0.1) + trailing dot RFC 6454 origin difference + unquoted/single-quoted/duplicate src
        html_logical = f"""<!doctype html>
<html><head>
  <SCRIPT TYPE="text/javascript; charset=utf-8" SRC=http://app.example.test:{self.server.port}/same.js></SCRIPT>
  <script src='http://app.example.test.:{self.server.port}/SECRET_TRAILING_DOT.js'></script>
  <script src="http://127.0.0.1:{self.server.port}/SECRET_IP_MISMATCH.js"></script>
  <script src="https://first-dup.example.test/SECRET_FIRST.js" src="/ignored-second.js"></script>
  <script src="/first-local.js" src="https://ignored-second.example.test/SECRET_SECOND.js"></script>
</head></html>"""
        self.server.set_response(html_logical)
        rec, out, err, conns, reqs = self.run_against_target(host="app.example.test", ip="127.0.0.1")
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "SECRET_TRAILING_DOT",
                "SECRET_IP_MISMATCH",
                "first-dup.example.test",
                "ignored-second.example.test",
                "SECRET_FIRST",
                "SECRET_SECOND",
            ],
        )
        o = self.obs(rec)
        self.assertTrue(o["external_scripts_observed"])
        self.assertEqual(o["counts"]["external_script_refs"], 3)
        self.assertEqual(o["counts"]["same_origin_script_refs"], 2)

        # 4. XHTML self-closing <script ... />
        xhtml = """<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"><head>
  <script src="https://xhtml-one.example.test/SECRET_X1.js"/>
  <script src="https://xhtml-two.example.test/SECRET_X2.js" />
</head><body/></html>"""
        self.server.set_response(xhtml, headers=[("Content-Type", "application/xhtml+xml")])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["xhtml-one.example.test", "xhtml-two.example.test", "SECRET_X1", "SECRET_X2"])
        o = self.obs(rec)
        self.assertEqual(o["media_type_category"], "xhtml")
        self.assertEqual(o["counts"]["external_script_refs"], 2)
        self.assertEqual(o["counts"]["distinct_external_origins"], 2)

        # 5. Missing Content-Type with HTML markup -> medium confidence positive
        self.server.set_response(
            '<!doctype html><html><script src="https://no-ct.example.test/SECRET_NOCT.js"></script></html>',
            headers=[],
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["no-ct.example.test", "SECRET_NOCT"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "medium")
        self.assertEqual(self.obs(rec)["media_type_category"], "missing")

    def test_03_negative_same_origin_non_js_and_comments_raw_script_text(self) -> None:
        # 1. Pure same-origin, inline, empty src, non-HTTP scheme, non-JS type, and external <base> with no relative scripts after it
        html_neg = f"""<!doctype html>
<html><head>
  <script src="before-base.js"></script>
  <script src="//127.0.0.1:{self.server.port}/same-schemerel.js"></script>
  <base href="https://unused-base.example.test/SECRET_UNUSED_BASE/">
  <script src="http://127.0.0.1:{self.server.port}/same-abs.js"></script>
  <script src=""></script>
  <script src="data:text/javascript,SECRET_DATA_URI"></script>
  <script type="application/ld+json" src="https://schema.example.test/SECRET_LD.json"></script>
  <script>console.log("SECRET_INLINE_OK");</script>
  <scripting src="https://fake-tag.example.test/SECRET_TAG.js"></scripting>
  <basefont href="https://fake-basefont.example.test/">
</head><body><p>Hello</p></body></html>"""
        self.server.set_response(html_neg)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "unused-base.example.test",
                "SECRET_UNUSED_BASE",
                "SECRET_DATA_URI",
                "schema.example.test",
                "SECRET_LD",
                "SECRET_INLINE_OK",
                "fake-tag.example.test",
                "SECRET_TAG",
                "fake-basefont.example.test",
            ],
        )
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        o = self.obs(rec)
        self.assertEqual(o["classification"], "no_external_scripts")
        self.assertFalse(o["external_scripts_observed"])
        self.assertTrue(o["counts_complete"])
        self.assertEqual(o["counts"]["external_script_refs"], 0)
        self.assertEqual(o["counts"]["same_origin_script_refs"], 3)
        self.assertEqual(o["counts"]["empty_src_refs"], 1)
        self.assertEqual(o["counts"]["non_http_scheme_refs"], 1)
        self.assertEqual(o["counts"]["non_js_type_src_refs"], 1)
        self.assertEqual(o["counts"]["inline_scripts"], 1)

        # 2. HTML comments, raw <script> text, <style>, <textarea>, <title>, <xmp>, <iframe>, and <template>
        html_raw = """<!doctype html>
<html><head>
  <title><script src="https://title-raw.example.test/SECRET_TITLE.js"></script></title>
  <!-- <base href="https://comment-base.example.test/SECRET_CBASE/"> -->
  <!-- <script src="https://comment-ext.example.test/SECRET_COMMENT.js"></script> -->
  <style>/* <script src="https://style-raw.example.test/SECRET_STYLE.js"></script> */</style>
  <script>
    // <base href="https://js-raw-base.example.test/SECRET_JSBASE/">
    var s1 = '<script src="https://js-raw.example.test/SECRET_JSRAW1.js">';
    var s2 = '<script src="https://js-raw2.example.test/SECRET_JSRAW2.js"><\\/script>';
  </script>
  <script src="/local-with-raw-body.js"><script src="https://nested-raw.example.test/SECRET_NESTED.js"></script>
</head><body>
  <textarea><script src="https://textarea-raw.example.test/SECRET_TA.js"></script></textarea>
  <xmp><script src="https://xmp-raw.example.test/SECRET_XMP.js"></script></xmp>
  <iframe><script src="https://iframe-raw.example.test/SECRET_IFRAME.js"></script></iframe>
  <template>
    <!-- </template> -->
    <script>const literal = '</template>';</script>
    <span title="</template>"></span>
    <template><script src="https://nested-tpl.example.test/SECRET_NTPL.js"></script></template>
    <script src="https://tpl-raw.example.test/SECRET_TPL.js"></script>
  </template>
  <script src="still-same-origin.js"></script>
  <noscript><script src="https://unused.invalid/example.js"></script></noscript>
  <plaintext><script src="https://unused.invalid/example.js"></script>
</body></html>"""
        self.server.set_response(html_raw)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "title-raw.example.test",
                "comment-base.example.test",
                "comment-ext.example.test",
                "style-raw.example.test",
                "js-raw.example.test",
                "js-raw2.example.test",
                "nested-raw.example.test",
                "textarea-raw.example.test",
                "xmp-raw.example.test",
                "iframe-raw.example.test",
                "nested-tpl.example.test",
                "tpl-raw.example.test",
                "SECRET_COMMENT",
                "SECRET_JSRAW1",
                "SECRET_TPL",
            ],
        )
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
        o = self.obs(rec)
        self.assertFalse(o["external_scripts_observed"])
        self.assertFalse(o["base_href_present"])
        self.assertEqual(o["counts"]["external_script_refs"], 0)
        self.assertEqual(o["counts"]["same_origin_script_refs"], 2)
        self.assertEqual(o["counts"]["inline_scripts"], 1)

        # 3. Short bogus comments <!--> and <!---> must NOT swallow a following real external script
        html_bogus = '<!doctype html><html><head><!--><!---><!-- test --!><script src="https://after-bogus.example.test/SECRET_BOGUS.js"></script></head></html>'
        self.server.set_response(html_bogus)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["after-bogus.example.test", "SECRET_BOGUS"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(self.obs(rec)["counts"]["external_script_refs"], 1)

        # 4. Same-origin relative <base href="/assets/"> keeps relative scripts same-origin
        html_rel_base = '<!doctype html><html><head><base href="/SECRET_LOCAL_BASE/"><script src="app.js"></script></head></html>'
        self.server.set_response(html_rel_base)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_LOCAL_BASE", "app.js"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
        o = self.obs(rec)
        self.assertTrue(o["base_href_present"])
        self.assertEqual(o["base_origin_relation"], "same_origin")
        self.assertEqual(o["counts"]["same_origin_script_refs"], 1)
        self.assertEqual(o["counts"]["external_script_refs"], 0)

    def test_04_inconclusive_redirects_status_content_type_and_ambiguous_urls(self) -> None:
        sec_port = self.secondary_server.port
        # 1. Redirect 302 with Location to secondary server + HTML body with external script -> NOT followed, inconclusive
        self.server.set_response(
            '<html><script src="https://redir-body.example.test/SECRET_REDIR.js"></script></html>',
            status=302,
            reason="Found",
            headers=[
                ("Location", f"http://127.0.0.1:{sec_port}/SECRET_LOC_PATH"),
                ("Content-Type", "text/html"),
            ],
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_LOC_PATH", "SECRET_REDIR", "redir-body.example.test"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(self.obs(rec)["classification"], "redirect_not_followed")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "redirect_not_followed")

        # 2. Auth challenge (401), non-200 (404, 500), non-HTML Content-Type, missing CT plaintext, empty body, binary body
        simple_inconclusive = [
            ("auth_401", 401, "Unauthorized", [("WWW-Authenticate", "Basic realm=SECRET_REALM"), ("Content-Type", "text/html")], "<html></html>", "auth_required", "auth_required", ["SECRET_REALM"]),
            ("status_404", 404, "Not Found", [("Content-Type", "text/html")], '<html><script src="https://err.example.test/SECRET_404.js"></script></html>', "non_200_status", "non_200_http_status", ["SECRET_404", "err.example.test"]),
            ("status_500", 500, "Internal Server Error", [("Content-Type", "text/html")], "<html>err</html>", "non_200_status", "non_200_http_status", []),
            ("json_ct", 200, "OK", [("Content-Type", "application/json; secret=SECRET_CT_PARAM")], '{"html":"<script src=https://json.example.test/a.js>"}', "non_html_content_type", "non_html_content_type", ["SECRET_CT_PARAM", "json.example.test"]),
            ("missing_ct_text", 200, "OK", [], "plain status ok SECRET_PLAIN", "non_html_content_type", "missing_content_type_non_html", ["SECRET_PLAIN"]),
            ("empty_body", 200, "OK", [("Content-Type", "text/html")], "", "empty_body", "empty_body", []),
            ("binary_nul_body", 200, "OK", [("Content-Type", "text/html")], b"\x00\x01\x02\x03\x04SECRET_NUL_BIN", "binary_body", "binary_body", ["SECRET_NUL_BIN"]),
        ]
        for label, status, reason, hdrs, body, exp_cls, exp_code, forbidden in simple_inconclusive:
            with self.subTest(inconclusive=label):
                self.server.set_response(body, status=status, reason=reason, headers=hdrs)
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(self.obs(rec)["classification"], exp_cls)
                self.assertEqual(rec["output"]["data"]["reason"]["code"], exp_code)

        # 3. Ambiguous / malformed <script src> and ambiguous <base href> -> inconclusive (never silent negative)
        ambig_cases = [
            ("userinfo_src", '<!doctype html><script src="https://admin:SECRET_USERINFO_PW@cdn.example.test/a.js"></script>', 1, 0, ["SECRET_USERINFO_PW", "cdn.example.test"]),
            ("noncanonical_ipv4", '<!doctype html><script src="http://0x0a000001/SECRET_HEXIP.js"></script>', 1, 0, ["0x0a000001", "SECRET_HEXIP"]),
            ("backslash_url", '<!doctype html><script src="\\\\evil.example.test/SECRET_BS.js"></script>', 1, 0, ["evil.example.test", "SECRET_BS"]),
            ("http_no_slashes", '<!doctype html><script src="http:cdn.example.test/SECRET_NOSLASH.js"></script>', 1, 0, ["cdn.example.test", "SECRET_NOSLASH"]),
            ("ambig_base_rel", '<!doctype html><base href="http://user:SECRET_BASE_PW@cdn.example.test/"><script src="rel.js"></script>', 1, 0, ["SECRET_BASE_PW", "cdn.example.test"]),
            ("malformed_port", '<!doctype html><script src="https://cdn.example.test:99999/SECRET_PORT.js"></script>', 0, 1, ["cdn.example.test", "SECRET_PORT", "99999"]),
            ("malformed_ipv6", '<!doctype html><script src="https://[2001:db8::1::2]/SECRET_V6.js"></script>', 0, 1, ["2001:db8", "SECRET_V6"]),
        ]
        for label, body, exp_ambig, exp_mal, forbidden in ambig_cases:
            with self.subTest(ambiguous=label):
                self.server.set_response(body)
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                o = self.obs(rec)
                self.assertEqual(o["classification"], "ambiguous_script_references")
                self.assertEqual(o["counts"]["ambiguous_src_refs"], exp_ambig)
                self.assertEqual(o["counts"]["malformed_src_refs"], exp_mal)

    def test_05_truncation_cases(self) -> None:
        # 1. >16 KiB HTML with external script AFTER 16 KiB -> inconclusive (cannot confirm absence)
        pad = "<!-- " + ("a" * 16500) + " -->"
        html_after = f'<!doctype html><html><body>{pad}<script src="https://tail.example.test/SECRET_TAIL.js"></script></body></html>'
        self.assertGreater(len(html_after), 16384)
        self.server.set_response(html_after)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["tail.example.test", "SECRET_TAIL"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertTrue(o["body_truncated"])
        self.assertFalse(o["counts_complete"])
        self.assertFalse(o["external_scripts_observed"])
        self.assertEqual(o["classification"], "truncated_inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "response_truncated")

        # 2. >16 KiB HTML with external script BEFORE 16 KiB -> observed (medium confidence, lower-bound counts)
        html_before = f'<!doctype html><html><head><script src="https://head.example.test/SECRET_HEAD.js"></script></head><body>{"x" * 17000}</body></html>'
        self.server.set_response(html_before)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["head.example.test", "SECRET_HEAD"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "medium")
        o = self.obs(rec)
        self.assertTrue(o["body_truncated"])
        self.assertFalse(o["counts_complete"])
        self.assertTrue(o["external_scripts_observed"])
        self.assertEqual(o["classification"], "external_scripts_observed_truncated")
        self.assertEqual(o["counts"]["external_script_refs"], 1)

        # 3. <script src=...> cut off right across the 16384-byte slice boundary
        prefix = "<!doctype html><html><body>" + ("p" * (16384 - 50))
        html_cutoff = prefix + '<script src="https://cutoff.example.test/SECRET_CUTOFF.js"></script></body></html>'
        self.server.set_response(html_cutoff)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["cutoff.example.test", "SECRET_CUTOFF"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertTrue(o["body_truncated"])
        self.assertTrue(o["parse_truncated"])
        self.assertFalse(o["counts_complete"])
        self.assertFalse(o["external_scripts_observed"])

        # 4. Bounded parser limits: >256 <script> tags and dense 16 KiB tags stay within CPU/memory limits
        many_scripts = "<!doctype html><html><body>" + ("<script></script>" * 270) + "</body></html>"
        self.assertLess(len(many_scripts), 16384)
        self.server.set_response(many_scripts)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertFalse(o["counts_complete"])
        self.assertEqual(o["counts"]["script_tags_total"], 256)
        self.assertIn("script_tag_limit_reached", o.get("diagnostics", []))

        dense_tags = "<!doctype html>" + ("<a>" * 5400)
        self.server.set_response(dense_tags)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        o = self.obs(rec)
        self.assertFalse(o["counts_complete"])
        self.assertIn("scan_token_limit_reached", o.get("diagnostics", []))

    def test_06_transport_errors_and_no_banner_leaks(self) -> None:
        self.server.set_response(raw_payload=b"SSH-2.0-OpenSSH_9.6_SECRET_BANNER\r\n")
        rec, out, err, conns, _ = self.run_against_target()
        self.assertEqual(conns, 1)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_BANNER", "OpenSSH_9.6"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(rec)["classification"], "unavailable")

        # Non-UTF-8 binary payload rejected by host HTTP capability must not leak body bytes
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

    def test_07_off_port_unknown_conflicting_and_facts_confidence(self) -> None:
        pos_html = '<!doctype html><html><script src="https://cdn.example.test/SECRET_OFFPORT.js"></script></html>'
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
                self.assert_inventory_and_no_leaks(rec, out + err, ["cdn.example.test", "SECRET_OFFPORT"])
                self.assertTrue(self.obs(rec)["external_scripts_observed"])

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
            self.assert_inventory_and_no_leaks(r, out + err, ["cdn.example.test", "SECRET_OFFPORT"])
            self.assertTrue(self.obs(r)["external_scripts_observed"])
        if "confidence" in SCRIBE_CLI.name:
            self.assertAlmostEqual(
                by_key[(self.server.port, "http")]["output"]["data"]["identity"]["supplied"]["confidence"],
                0.95,
            )
        refused = by_key[(closed_port, "http")]
        self.assertEqual(refused["status"], "completed")
        self.assertEqual(self.obs(refused)["classification"], "unavailable")

    def test_08_disabled_identity_filtered_guards_and_invalid_args_zero_connects(self) -> None:
        pos_html = '<!doctype html><html><script src="https://cdn.example.test/SECRET_GUARD.js"></script></html>'

        # 1. dispatch_mode = "disabled" -> zero connects
        self.server.set_response(pos_html)
        rec, out, err, conns, reqs = self.run_against_target(script_args={"dispatch_mode": "disabled"})
        self.assertEqual(rec["status"], "skipped")
        self.assertEqual(conns, 0)
        self.assertEqual(reqs, [])
        self.assert_inventory_and_no_leaks(rec, out + err, ["cdn.example.test", "SECRET_GUARD"])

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

        # 3. dispatch_mode = "identity-filtered" with matching HTTP service -> runs 1 GET /
        self.server.set_response(pos_html)
        rec, out, err, conns, reqs = self.run_against_target(
            service="http", script_args={"dispatch_mode": "identity-filtered"}
        )
        self.assertEqual(rec["status"], "completed")
        self.assert_single_get_root(conns, reqs)
        self.assertEqual(rec["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")
        self.assertTrue(self.obs(rec)["external_scripts_observed"])
        self.assert_inventory_and_no_leaks(rec, out + err, ["cdn.example.test", "SECRET_GUARD"])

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

        # 5. Disallowed / crawler / custom args -> error, zero connects, secret values omitted
        bad_args_cases = [
            ("path_arg", {"path": "/admin"}),
            ("url_arg", {"url": "/other"}),
            ("method_arg", {"method": "HEAD"}),
            ("maxdepth", {"maxdepth": 3}),
            ("maxpagecount", {"maxpagecount": 30}),
            ("withinhost", {"withinhost": 0}),
            ("withindomain", {"withindomain": 0}),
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
                    rec, out + err, ["SECRET_ARG_TOKEN", "SECRET_ARG_COOKIE", "SECRET_GUARD"]
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
