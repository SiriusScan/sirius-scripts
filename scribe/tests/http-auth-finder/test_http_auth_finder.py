#!/usr/bin/env python3
"""Loopback-only synthetic fixture test suite for scribe/http-auth-finder.lua.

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
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-auth-finder.lua"
SPEC_PATH = TEST_DIR / "http-auth-finder.spec.lua"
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


class HttpAuthFinderScribeTest(unittest.TestCase):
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
            '<!doctype html><html><body><form action="/secondary"><input type="password"></form></body></html>'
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
        for forbidden_hdr in (
            "authorization",
            "proxy-authorization",
            "cookie",
            "x-api-key",
            "x-auth-token",
        ):
            self.assertNotIn(forbidden_hdr, req["headers"])
        sec_conns, sec_reqs = self.secondary_server.snapshot()
        self.assertEqual(sec_conns, 0, f"secondary host must never be contacted (got {sec_conns} connects)")
        self.assertEqual(sec_reqs, [], f"secondary host must receive 0 requests (got {sec_reqs})")

    def assert_inventory_and_no_leaks(
        self, rec: dict, combined_text: str, forbidden_tokens: list[str]
    ) -> None:
        if rec["status"] == "completed":
            self.assertEqual(rec["verdict"], "unknown")
            out = rec["output"]
            self.assertEqual(out.get("findings", []), [])
            data = out["data"]
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            o = data["assessment"]["observations"]
            self.assertEqual(o["method"], "GET")
            self.assertEqual(o["request_path"], "/")
            self.assertFalse(o["credentials_sent"])
            self.assertFalse(o["crawled"])
            self.assertFalse(o["redirect_followed"])
            self.assertFalse(o["form_submitted"])
            if "counts" in o:
                c = o["counts"]
                self.assertEqual(
                    c["password_inputs_total"],
                    c["password_inputs_in_forms"] + c["standalone_password_inputs"],
                )
                self.assertLessEqual(c["forms_with_password_input"], c["forms_total"])
                self.assertLessEqual(c["forms_with_password_input"], c["password_inputs_in_forms"])
        for token in forbidden_tokens:
            self.assertNotIn(token, combined_text, f"leaked private/raw token {token!r}")

    def test_01_deterministic_compose_check_and_list_modules(self) -> None:
        spec_source = SPEC_PATH.read_text(encoding="utf-8")
        composed_1 = compose.compose_source(spec_source)
        composed_2 = compose.compose_source(spec_source)
        self.assertEqual(composed_1, composed_2, "compose_source must be deterministic")
        on_disk = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(on_disk, composed_1, "scribe/http-auth-finder.lua is out of sync with spec")

        _, _, check_recs = self.run_scribe(["--check"])
        self.assertEqual(len(check_recs), 1)
        self.assertEqual(check_recs[0]["status"], "checked")

        _, _, list_recs = self.run_scribe(["--list-modules"])
        self.assertEqual(len(list_recs), 1)
        meta = list_recs[0]
        self.assertEqual(meta["dialect"], "sirius")
        self.assertEqual(meta["match"], {"protocols": ["tcp"]})
        self.assertEqual(meta.get("warnings", []), [])

    def test_02_positive_password_input_forms_and_no_leaks(self) -> None:
        # Registration / reset form with 2 password inputs + search form without password input,
        # plus sensitive form action/name/id/value/cookie attributes that must never leak.
        html = (
            "<!doctype html><html><body>"
            '<form action="/secret/register?token=SECRET_ACTION_TOK" id="SECRET_FORM_ID" name="SECRET_FORM_NAME" method="post">'
            '<input type="email" name="SECRET_EMAIL_FIELD" value="alice@example.test">'
            '<input type="password" name="SECRET_PASS_FIELD_1" value="SECRET_PASS_VAL_1" placeholder="SECRET_PLACEHOLDER_1">'
            '<input required TYPE=\'PaSsWoRd\' name="SECRET_PASS_FIELD_2" value="SECRET_PASS_VAL_2">'
            "</form>"
            '<form action="/search"><input type="search" name="q"></form>'
            '<a href="/admin/login">Admin</a>'
            "</body></html>"
        )
        self.server.set_response(
            html,
            headers=[
                ("Content-Type", "text/html; charset=utf-8"),
                ("Set-Cookie", "sid=SECRET_COOKIE_VAL; HttpOnly"),
            ],
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assertEqual(rec["status"], "completed")
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "SECRET_ACTION_TOK",
                "/secret/register",
                "SECRET_FORM_ID",
                "SECRET_FORM_NAME",
                "SECRET_EMAIL_FIELD",
                "alice@example.test",
                "SECRET_PASS_FIELD_1",
                "SECRET_PASS_VAL_1",
                "SECRET_PLACEHOLDER_1",
                "SECRET_PASS_FIELD_2",
                "SECRET_PASS_VAL_2",
                "SECRET_COOKIE_VAL",
                "/admin/login",
            ],
        )
        a = rec["output"]["data"]["assessment"]
        o = a["observations"]
        self.assertEqual(a["outcome"], "observed")
        self.assertEqual(a["confidence"], "high")
        self.assertEqual(o["classification"], "password_input_forms_observed")
        self.assertTrue(o["password_input_forms_observed"])
        self.assertFalse(o["http_challenge_observed"])
        self.assertTrue(o["counts_complete"])
        self.assertEqual(o["counts"]["forms_total"], 2)
        self.assertEqual(o["counts"]["forms_with_password_input"], 1)
        self.assertEqual(o["counts"]["password_inputs_in_forms"], 2)
        self.assertEqual(o["counts"]["standalone_password_inputs"], 0)
        self.assertEqual(o["counts"]["password_inputs_total"], 2)
        # Must not claim authentication or protected locations in summary/reason.
        summary_lower = a["summary"].lower()
        self.assertNotIn("requires authentication", summary_lower)
        self.assertNotIn("protected location", summary_lower)

        # HTML5 variants: unquoted type=password, entity-encoded type, attribute containing '>',
        # first-attribute-wins duplicate type, external form="<id>" association, and multiple forms.
        html_variants = (
            "<!doctype html><html><body>"
            '<form id="SECRET_REF_FORM"><input type="text" name="u"></form>'
            '<input type=password form="SECRET_REF_FORM" value="SECRET_EXT_VAL">'
            '<form action="/f2"><input placeholder="a > b" type="&#112;assword" type="text"></form>'
            '<form action="/f3"><input type="text" type="password"></form>'
            "</body></html>"
        )
        self.server.set_response(html_variants)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_REF_FORM", "SECRET_EXT_VAL", "/f2", "/f3"])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(o["counts"]["forms_total"], 3)
        self.assertEqual(o["counts"]["forms_with_password_input"], 2)
        self.assertEqual(o["counts"]["password_inputs_in_forms"], 2)
        self.assertEqual(o["counts"]["standalone_password_inputs"], 0)

        # XHTML self-closing <input type="password"/> inside <form> + self-closing <form/>
        xhtml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<html xmlns="http://www.w3.org/1999/xhtml"><body>'
            '<form id="empty"/>'
            '<form action="/SECRET_XHTML"><input type="password" value="SECRET_XVAL"/></form>'
            "</body></html>"
        )
        self.server.set_response(xhtml, headers=[("Content-Type", "application/xhtml+xml")])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_XHTML", "SECRET_XVAL"])
        o = self.obs(rec)
        self.assertEqual(o["media_type_category"], "xhtml")
        self.assertEqual(o["counts"]["forms_total"], 2)
        self.assertEqual(o["counts"]["forms_with_password_input"], 1)

        # Missing Content-Type with recognizable HTML markup -> observed with medium confidence
        self.server.set_response('<form><input type="password"></form>', headers=[])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        a = rec["output"]["data"]["assessment"]
        self.assertEqual(a["outcome"], "observed")
        self.assertEqual(a["confidence"], "medium")
        self.assertEqual(a["observations"]["media_type_category"], "missing")

    def test_03_positive_401_and_407_challenge_presence_no_leaks(self) -> None:
        # 401 with WWW-Authenticate -> observed challenge presence, no raw header/realm/nonce/body leaks
        self.server.set_response(
            '<html><body><form action="/SECRET_401_ACTION"><input type="password" value="SECRET_401_VAL"></form></body></html>',
            status=401,
            reason="Unauthorized",
            headers=[
                ("Content-Type", "text/html"),
                (
                    "WWW-Authenticate",
                    'Digest realm="SECRET_REALM_401", nonce="SECRET_NONCE_401", opaque="SECRET_OPAQUE_401"',
                ),
            ],
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assertEqual(rec["status"], "completed")
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "SECRET_REALM_401",
                "SECRET_NONCE_401",
                "SECRET_OPAQUE_401",
                "SECRET_401_ACTION",
                "SECRET_401_VAL",
                "Digest",
            ],
        )
        a = rec["output"]["data"]["assessment"]
        o = a["observations"]
        self.assertEqual(a["outcome"], "observed")
        self.assertEqual(a["confidence"], "high")
        self.assertEqual(o["classification"], "http_challenge_observed")
        self.assertEqual(o["http_status"], 401)
        self.assertTrue(o["http_challenge_observed"])
        self.assertEqual(o["challenge_scope"], "origin")
        self.assertTrue(o["challenge_header_present"])
        self.assertFalse(o["password_input_forms_observed"])

        # 407 with Proxy-Authenticate -> observed proxy challenge presence, no leaks
        self.server.set_response(
            "Proxy auth required SECRET_407_BODY",
            status=407,
            reason="Proxy Authentication Required",
            headers=[
                ("Content-Type", "text/plain"),
                ("Proxy-Authenticate", 'Basic realm="SECRET_PROXY_REALM"'),
            ],
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assertEqual(rec["status"], "completed")
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["SECRET_PROXY_REALM", "SECRET_407_BODY", "Basic"]
        )
        a = rec["output"]["data"]["assessment"]
        o = a["observations"]
        self.assertEqual(a["outcome"], "observed")
        self.assertEqual(a["confidence"], "high")
        self.assertEqual(o["classification"], "http_challenge_observed")
        self.assertEqual(o["http_status"], 407)
        self.assertTrue(o["http_challenge_observed"])
        self.assertEqual(o["challenge_scope"], "proxy")
        self.assertTrue(o["challenge_header_present"])

    def test_04_negative_comments_script_textarea_template_and_non_password_inputs(self) -> None:
        decoy_html = (
            "<!doctype html><html><head>"
            '<title><form><input type="password"></form></title>'
            '<style>/* <form><input type="password"></form> */</style>'
            "</head><body>"
            '<!-- <form action="/SECRET_COMMENT"><input type="password" value="SECRET_CMT"></form> -->'
            "<!--><!--->"
            '<script>var html = "<form><input type=\'password\' value=\'SECRET_JS\'></form>";</script>'
            '<textarea><form><input type="password" value="SECRET_TA"></form></textarea>'
            '<template><!-- </template> --><form><input type="password" value="SECRET_TPL"></form></template>'
            '<template><script>const end = "</template>";</script><form><input type="password"></form></template>'
            '<template><div title="</template>"></div><form><input type="password"></form></template>'
            '<iframe><form><input type="password"></form></iframe>'
            '<div title="<form><input type=\'password\'></form>">Not a form</div>'
            '<form action="/SECRET_SEARCH">'
            '<input type="text" name="password" value="SECRET_TEXT_VAL">'
            '<input type="hidden" name="password" value="SECRET_HID_VAL">'
            '<input data-type="password" name="p">'
            '<input type="password-confirm">'
            '<input type=" password ">'
            '<input type="text" type="password">'
            '<button type="password">Submit</button>'
            '<script>var closeForm = "</form>"; var fake = "<input type=password>";</script>'
            '<textarea><input type="password"></textarea>'
            '<template><input type="password"></template>'
            "</form>"
            '<plaintext><form><input type="password"></form>'
            "</body></html>"
        )
        self.server.set_response(decoy_html)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assertEqual(rec["status"], "completed")
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "SECRET_COMMENT",
                "SECRET_CMT",
                "SECRET_JS",
                "SECRET_TA",
                "SECRET_TPL",
                "SECRET_SEARCH",
                "SECRET_TEXT_VAL",
                "SECRET_HID_VAL",
            ],
        )
        a = rec["output"]["data"]["assessment"]
        o = a["observations"]
        self.assertEqual(a["outcome"], "not_matched")
        self.assertEqual(a["confidence"], "high")
        self.assertEqual(o["classification"], "no_password_input_forms")
        self.assertFalse(o["password_input_forms_observed"])
        self.assertFalse(o["http_challenge_observed"])
        self.assertTrue(o["counts_complete"])
        self.assertEqual(o["counts"]["forms_total"], 1)
        self.assertEqual(o["counts"]["forms_with_password_input"], 0)
        self.assertEqual(o["counts"]["password_inputs_in_forms"], 0)
        self.assertEqual(o["counts"]["standalone_password_inputs"], 0)
        self.assertEqual(o["counts"]["password_inputs_total"], 0)

        # Soft-404 HTTP 200 HTML page with stray WWW-Authenticate header -> clean negative,
        # diagnostic notes unexpected challenge header, raw header secret never leaks.
        self.server.set_response(
            "<!doctype html><html><head><title>404 Not Found</title></head>"
            '<body><h1>404 Not Found</h1><form action="/search"><input type="search" name="q"></form></body></html>',
            headers=[
                ("Content-Type", "text/html"),
                ("WWW-Authenticate", 'Basic realm="SECRET_STRAY_REALM"'),
            ],
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_STRAY_REALM"])
        a = rec["output"]["data"]["assessment"]
        o = a["observations"]
        self.assertEqual(a["outcome"], "not_matched")
        self.assertFalse(o["http_challenge_observed"])
        self.assertFalse(o["password_input_forms_observed"])
        self.assertIn("challenge_header_without_401_or_407", o["diagnostics"])

        # Nested <form> inside <form>: per HTML5, nested <form> is ignored and password input
        # attaches to the outer form (forms_total = 1, forms_with_password_input = 1).
        self.server.set_response(
            '<!doctype html><html><body><form><form><input type="password"></form></body></html>'
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(o["counts"]["forms_total"], 1)
        self.assertEqual(o["counts"]["forms_with_password_input"], 1)
        self.assertIn("nested_form_tag", o["diagnostics"])

    def test_05_redirect_no_follow_and_inconclusive_cases(self) -> None:
        # 1. Redirects must NEVER be followed and Location must NEVER leak.
        for code in (301, 302, 307, 308):
            with self.subTest(redirect_status=code):
                self.secondary_server.reset_counts()
                loc = f"http://127.0.0.1:{self.secondary_server.port}/secret-login?next=SECRET_REDIR_{code}"
                self.server.set_response(
                    f'<html><body><a href="{loc}">Moved</a></body></html>',
                    status=code,
                    reason="Found",
                    headers=[("Location", loc), ("Content-Type", "text/html")],
                )
                rec, out, err, conns, reqs = self.run_against_target()
                self.assertEqual(rec["status"], "completed")
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, [f"SECRET_REDIR_{code}", "secret-login"])
                a = rec["output"]["data"]["assessment"]
                o = a["observations"]
                self.assertEqual(a["outcome"], "inconclusive")
                self.assertEqual(o["classification"], "redirect_not_followed")
                self.assertFalse(o["redirect_followed"])
                self.assertEqual(rec["output"]["data"]["reason"]["code"], "redirect_not_followed")

        # 2. 401 without WWW-Authenticate, 401 with empty WWW-Authenticate, 407 without Proxy-Authenticate
        for label, status, hdrs, expected_diag in (
            ("401_missing", 401, [("Content-Type", "text/html")], "missing_www_authenticate_header"),
            ("401_empty", 401, [("WWW-Authenticate", "   ")], "empty_challenge_header"),
            ("407_missing", 407, [("Content-Type", "text/plain")], "missing_proxy_authenticate_header"),
        ):
            with self.subTest(challenge_incomplete=label):
                self.server.set_response("Unauthorized", status=status, reason="Auth", headers=hdrs)
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, [])
                a = rec["output"]["data"]["assessment"]
                o = a["observations"]
                self.assertEqual(a["outcome"], "inconclusive")
                self.assertEqual(o["classification"], "http_challenge_missing_header")
                self.assertFalse(o["http_challenge_observed"])
                self.assertFalse(o["challenge_header_present"])
                self.assertIn(expected_diag, o["diagnostics"])

        # 3. Non-200 error pages (403, 404, 500) -> inconclusive
        for status in (403, 404, 500):
            with self.subTest(error_status=status):
                self.server.set_response(
                    '<html><form><input type="password"></form></html>',
                    status=status,
                    reason="Error",
                )
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, [])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(self.obs(rec)["classification"], "non_200_status")

        # 4. Non-HTML Content-Type, missing Content-Type plain text, empty body, binary body
        for label, body, hdrs, expected_cls in (
            ("json_ct", '{"form":"<form><input type=password></form>"}', [("Content-Type", "application/json")], "non_html_content_type"),
            ("text_ct", '<form><input type="password"></form>', [("Content-Type", "text/plain")], "non_html_content_type"),
            ("missing_ct_plain", "hello plain world", [], "non_html_content_type"),
            ("empty_body", "", [("Content-Type", "text/html")], "empty_body"),
            ("nul_binary_utf8", "\x00\x01\x02SECRET_BIN_HTML", [("Content-Type", "text/html")], "binary_body"),
        ):
            with self.subTest(inconclusive_body=label):
                self.server.set_response(body, headers=hdrs)
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_get_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_BIN_HTML"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(self.obs(rec)["classification"], expected_cls)

        # 5. Standalone <input type="password"> outside any <form> -> inconclusive
        self.server.set_response(
            '<!doctype html><html><body><div><input type="password" value="SECRET_ORPHAN"></div></body></html>'
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_ORPHAN"])
        a = rec["output"]["data"]["assessment"]
        o = a["observations"]
        self.assertEqual(a["outcome"], "inconclusive")
        self.assertEqual(a["confidence"], "low")
        self.assertEqual(o["classification"], "standalone_password_input_without_form")
        self.assertFalse(o["password_input_forms_observed"])
        self.assertEqual(o["counts"]["forms_total"], 0)
        self.assertEqual(o["counts"]["forms_with_password_input"], 0)
        self.assertEqual(o["counts"]["standalone_password_inputs"], 1)

        # 6. Non-UTF-8 binary payload rejected by host capability -> unavailable, zero body leak
        self.server.set_response(
            b"\x89PNG\r\n\x1a\n\x00\x00SECRET_PNG_BIN", headers=[("Content-Type", "text/html")]
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_PNG_BIN"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")

        # 7. Closed port -> unavailable, 1 attempt
        closed_port = reserve_closed_tcp_port()
        rec, _, _, _, _ = self.run_against_target(port=closed_port)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(rec["output"]["data"]["io"]["requests_attempted"], 1)

    def test_06_truncation_and_parse_bounds(self) -> None:
        # 1. Password form AFTER 16 KiB limit -> truncated_inconclusive (never clean negative)
        padding = "a" * 17000
        body_tail = (
            f"<!doctype html><html><body><p>{padding}</p>"
            '<form action="/SECRET_TAIL"><input type="password" value="SECRET_TAIL_PW"></form>'
            "</body></html>"
        )
        self.server.set_response(body_tail)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_TAIL", "SECRET_TAIL_PW"])
        a = rec["output"]["data"]["assessment"]
        o = a["observations"]
        self.assertEqual(a["outcome"], "inconclusive")
        self.assertEqual(o["classification"], "truncated_inconclusive")
        self.assertTrue(o["body_truncated"])
        self.assertFalse(o["counts_complete"])
        self.assertEqual(o["counts"]["forms_with_password_input"], 0)

        # 2. Password form BEFORE 16 KiB limit -> observed_truncated (medium confidence, lower bound)
        body_head = (
            '<!doctype html><html><body><form action="/SECRET_HEAD"><input type="password"></form>'
            f"<p>{padding}</p></body></html>"
        )
        self.server.set_response(body_head)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_HEAD"])
        a = rec["output"]["data"]["assessment"]
        o = a["observations"]
        self.assertEqual(a["outcome"], "observed")
        self.assertEqual(a["confidence"], "medium")
        self.assertEqual(o["classification"], "password_input_forms_observed_truncated")
        self.assertTrue(o["body_truncated"])
        self.assertFalse(o["counts_complete"])
        self.assertEqual(o["counts"]["forms_with_password_input"], 1)

        # 3. Unclosed comment truncated at 16 KiB -> parse_truncated = true, inconclusive
        body_unclosed_cmt = "<!doctype html><html><body><!-- " + ("x" * 17000)
        self.server.set_response(body_unclosed_cmt)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertTrue(o["body_truncated"])
        self.assertTrue(o["parse_truncated"])
        self.assertFalse(o["counts_complete"])

        # 4. Oversized start tag (>4096 bytes) containing fake form inside quoted attribute ->
        #    limit_reached, inconclusive, zero false positives from inside oversized attribute.
        oversized_tag = (
            '<!doctype html><html><body><div data-blob="'
            + ("A" * 4500)
            + '<form><input type=\'password\'></form>"></div></body></html>'
        )
        self.server.set_response(oversized_tag)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        a = rec["output"]["data"]["assessment"]
        o = a["observations"]
        self.assertEqual(a["outcome"], "inconclusive")
        self.assertEqual(o["classification"], "truncated_inconclusive")
        self.assertFalse(o["counts_complete"])
        self.assertEqual(o["counts"]["forms_with_password_input"], 0)
        self.assertIn("tag_parse_limit_reached", o["diagnostics"])

        # 5. Truncated mid-<input> start tag at 16 KiB -> parse_truncated = true, inconclusive
        prefix_mid = "<!doctype html><html><body><p>" + ("b" * (16384 - 55)) + '</p><form><input type="password"></form>'
        self.server.set_response(prefix_mid)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertTrue(o["body_truncated"])
        self.assertTrue(o["parse_truncated"])
        self.assertFalse(o["counts_complete"])

        # 6. Exceeding MAX_ATTRS_PER_TAG (64) on <input> before type="password" ->
        #    limit_reached, inconclusive (never a clean negative)
        many_attrs = " ".join(f'data-a{i}="1"' for i in range(70))
        body_many_attrs = f'<!doctype html><html><body><form><input {many_attrs} type="password"></form></body></html>'
        self.server.set_response(body_many_attrs)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertFalse(o["body_truncated"])
        self.assertFalse(o["counts_complete"])
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "parse_limit_reached")
        self.assertIn("tag_parse_limit_reached", o["diagnostics"])

        # 7. Exceeding MAX_SCAN_TOKENS (4096) within 16 KiB -> scan_token_limit_reached, inconclusive
        body_many_tokens = (
            "<!doctype html><html><body>"
            + ("<i>" * 4200)
            + '<form><input type="password"></form></body></html>'
        )
        self.assertLess(len(body_many_tokens), 16384)
        self.server.set_response(body_many_tokens)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertFalse(o["body_truncated"])
        self.assertFalse(o["counts_complete"])
        self.assertIn("scan_token_limit_reached", o["diagnostics"])

        # 8. Exceeding MAX_FORMS (128) within 16 KiB -> form_limit_reached, inconclusive
        body_many_forms = (
            "<!doctype html><html><body>"
            + ("<form></form>" * 130)
            + '<form><input type="password"></form></body></html>'
        )
        self.assertLess(len(body_many_forms), 16384)
        self.server.set_response(body_many_forms)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_get_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertFalse(o["body_truncated"])
        self.assertFalse(o["counts_complete"])
        self.assertIn("form_limit_reached", o["diagnostics"])

    def test_07_off_port_unknown_conflicting_and_facts_confidence(self) -> None:
        pos_html = (
            '<!doctype html><html><body><form action="/SECRET_OFFPORT">'
            '<input type="password" name="SECRET_PW"></form></body></html>'
        )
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
                self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_OFFPORT", "SECRET_PW"])
                self.assertTrue(self.obs(rec)["password_input_forms_observed"])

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
            self.assert_inventory_and_no_leaks(r, out + err, ["SECRET_OFFPORT", "SECRET_PW"])
            self.assertTrue(self.obs(r)["password_input_forms_observed"])
        if "confidence" in SCRIBE_CLI.name:
            self.assertAlmostEqual(
                by_key[(self.server.port, "http")]["output"]["data"]["identity"]["supplied"]["confidence"],
                0.95,
            )
        refused = by_key[(closed_port, "http")]
        self.assertEqual(refused["status"], "completed")
        self.assertEqual(self.obs(refused)["classification"], "unavailable")

    def test_08_disabled_identity_filtered_guards_and_invalid_args_zero_connects(self) -> None:
        pos_html = (
            '<!doctype html><html><body><form action="/SECRET_GUARD">'
            '<input type="password"></form></body></html>'
        )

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

        # 3. dispatch_mode = "identity-filtered" with matching HTTP service -> runs 1 GET /
        self.server.set_response(pos_html)
        rec, out, err, conns, reqs = self.run_against_target(
            service="http", script_args={"dispatch_mode": "identity-filtered"}
        )
        self.assertEqual(rec["status"], "completed")
        self.assert_single_get_root(conns, reqs)
        self.assertEqual(rec["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")
        self.assertTrue(self.obs(rec)["password_input_forms_observed"])
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_GUARD"])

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

        # 5. Disallowed / crawler / custom args -> error, zero connects, secret arg values omitted
        bad_args_cases = [
            ("path_arg", {"path": "/login"}),
            ("url_arg", {"url": "/admin"}),
            ("nse_url_arg", {"http-auth-finder.url": "/admin"}),
            ("method_arg", {"method": "HEAD"}),
            ("maxdepth", {"maxdepth": 3}),
            ("maxpagecount", {"maxpagecount": 20}),
            ("withinhost", {"withinhost": True}),
            ("withindomain", {"withindomain": True}),
            ("follow_redirects", {"follow_redirects": True}),
            ("headers_arg", {"headers": {"Authorization": "Bearer SECRET_ARG_TOKEN"}}),
            ("cookie_arg", {"cookie": "sid=SECRET_ARG_COOKIE"}),
            ("credentials_arg", {"credentials": "admin:SECRET_ARG_PASS"}),
            ("bad_cutoff_zero", {"skip_conflicting_product_at": 0}),
            ("bad_cutoff_gt_one", {"skip_conflicting_product_at": 1.5}),
            ("bad_dispatch_mode", {"dispatch_mode": "aggressive"}),
        ]
        for label, bad_args in bad_args_cases:
            with self.subTest(bad_arg=label):
                self.server.set_response(pos_html)
                rec, out, err, conns, reqs = self.run_against_target(script_args=bad_args, expect_rc=1)
                self.assertEqual(rec["status"], "error")
                self.assertEqual(conns, 0)
                self.assertEqual(reqs, [])
                self.assert_inventory_and_no_leaks(
                    rec,
                    out + err,
                    ["SECRET_ARG_TOKEN", "SECRET_ARG_COOKIE", "SECRET_ARG_PASS", "SECRET_GUARD"],
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
