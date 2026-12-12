#!/usr/bin/env python3
"""Loopback fixture tests for scribe/http-cross-domain.lua.

Exercises the actual scribe-cli --dialect sirius binary against loopback
127.0.0.1 ephemeral ports. The module fetches only /crossdomain.xml and
/clientaccesspolicy.xml and parses them live in each run.

Covers the two catalog conditions
SCRIBE-HTTP-CROSS-DOMAIN-FLASH-WILDCARD and
SCRIBE-HTTP-CROSS-DOMAIN-SILVERLIGHT-WILDCARD: affirmative findings only
under an explicit restrictive profile policy, inventory-only/unknown without
it, and negatives for scoped domains, commented-out wildcards,
header-only wildcards, and Silverlight wildcard/grant in disjoint policy
blocks.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

TEST_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[2]
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-cross-domain.lua"
SPEC_PATH = TEST_DIR / "http-cross-domain.spec.lua"
MANIFEST_PATH = REPO_ROOT / "scribe" / "manifest.json"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

ALLOWED_PATHS = {"/crossdomain.xml", "/clientaccesspolicy.xml"}
POLICY = {"policy_id": "legacy-browser-policy", "vantage_class": "external", "require_no_wildcard_origins": True}

sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


class SyntheticPolicyServer:
    def __init__(self) -> None:
        self.routes: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.connections = 0
        self.requests: list[dict] = []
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

    def configure(self, routes: dict[str, dict]) -> None:
        with self.lock:
            self.routes = dict(routes)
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
            path = parts[1] if len(parts) > 1 else ""
            headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append({"method": method, "path": path, "headers": headers})
                route = self.routes.get(path)
            if route is None:
                body = b"Not Found"
                resp = (
                    b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n" + body
                )
                conn.sendall(resp)
                return
            body_bytes = route.get("body", "").encode("utf-8")
            header_lines = [f"HTTP/1.1 {route['status']} {route['reason']}"]
            for name, value in route.get("headers", []):
                header_lines.append(f"{name}: {value}")
            if route["status"] != 204:
                header_lines.append(f"Content-Length: {len(body_bytes)}")
            header_lines.append("Connection: close")
            payload = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1")
            if route["status"] != 204 and method != "HEAD":
                payload += body_bytes
            conn.sendall(payload)


def xml_route(body: str) -> dict:
    return {"status": 200, "reason": "OK", "headers": [["Content-Type", "application/xml"]], "body": body}


NOT_FOUND = {"status": 404, "reason": "Not Found", "headers": [["Content-Type", "text/plain"]], "body": "Not Found"}

FLASH_WILDCARD = """<?xml version="1.0" encoding="UTF-8"?>
<cross-domain-policy>
  <site-control permitted-cross-domain-policies="all"/>
  <allow-access-from domain="*" secure="false"/>
</cross-domain-policy>
"""

SILVERLIGHT_WILDCARD = """<?xml version="1.0" encoding="utf-8"?>
<access-policy>
  <cross-domain-access>
    <policy>
      <allow-from http-request-headers="SOAPAction">
        <domain uri="*"/>
        <domain uri="https://*.partner.example.org"/>
      </allow-from>
      <grant-to>
        <resource path="/" include-subpaths="true"/>
      </grant-to>
    </policy>
  </cross-domain-access>
</access-policy>
"""


def mapped_id(module_id: str, finding_id: str) -> str:
    """Community scanner mapper formula for a local finding ID."""
    return f"SCRIBE-{module_id.upper()}-{finding_id.upper()}"


class HttpCrossDomainScribeTest(unittest.TestCase):
    server: SyntheticPolicyServer

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        cls.server = SyntheticPolicyServer()
        cls.server.start()
        assert cls.server.port not in {80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888}

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()

    def run_scribe(self, routes, script_args=None):
        self.server.configure(routes)
        cmd = [str(SCRIBE_CLI), "--dialect", "sirius", "--script", str(SCRIPT_PATH),
               "--host", "127.0.0.1", "--port", str(self.server.port), "--protocol", "tcp"]
        if script_args is not None:
            cmd.extend(["--args", json.dumps(script_args)])
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(records), 1)
        _, reqs = self.server.snapshot()
        for req in reqs:
            self.assertEqual(req["method"], "GET")
            self.assertIn(req["path"], ALLOWED_PATHS)
            for forbidden in ("authorization", "proxy-authorization", "cookie", "x-api-key"):
                self.assertNotIn(forbidden, req["headers"])
        return records[0], proc.stdout, reqs

    def findings(self, rec):
        return rec.get("output", {}).get("findings") or []

    def test_01_static_compose_manifest_and_mapper_ids(self):
        proc = subprocess.run([str(SCRIBE_CLI), "--check", "--dialect", "sirius", "--script", str(SCRIPT_PATH)],
                              cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(SCRIPT_PATH.read_text(encoding="utf-8"),
                         compose.compose_source(SPEC_PATH.read_text(encoding="utf-8")))
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))["modules"]
        entry = manifest["http-cross-domain"]
        self.assertEqual(entry["path"], "scribe/http-cross-domain.lua")
        self.assertEqual(entry["sha256"], hashlib.sha256(SCRIPT_PATH.read_bytes()).hexdigest())
        self.assertEqual(entry["policy_args"], {
            "policy_id": {"type": "identifier"},
            "vantage_class": {"type": "enum", "values": ["internal", "external", "loopback"]},
            "require_no_wildcard_origins": {"type": "boolean"},
        })
        # Exact catalog IDs via the documented mapper formula.
        self.assertEqual(mapped_id("http-cross-domain", "flash-wildcard"),
                         "SCRIBE-HTTP-CROSS-DOMAIN-FLASH-WILDCARD")
        self.assertEqual(mapped_id("http-cross-domain", "silverlight-wildcard"),
                         "SCRIBE-HTTP-CROSS-DOMAIN-SILVERLIGHT-WILDCARD")

    @unittest.skipUnless(os.environ.get("SCRIBE_APP_SCANNER"), "set SCRIBE_APP_SCANNER to test Community profile admission")
    def test_saved_community_profile(self):
        scanner = pathlib.Path(os.environ["SCRIBE_APP_SCANNER"]).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            overlay = pathlib.Path(tmp) / "overlay.json"
            replacement = {str(scanner / "internal/scan/catalog_cross_domain_test.go"): str(TEST_DIR / "community_test.go")}
            overlay.write_text(json.dumps({"Replace": replacement}))
            subprocess.run(
                ["go", "test", "-race", "-mod=readonly", "-overlay", str(overlay), "-count=1",
                 "-run", "^TestCrossDomainSavedProfile$", "./internal/scan"],
                cwd=scanner, env={**os.environ, "CROSS_DOMAIN_REPO": str(REPO_ROOT), "DB_HOST": tmp}, check=True,
            )

    def test_02_restrictive_policy_both_wildcards_emit_findings(self):
        routes = {"/crossdomain.xml": xml_route(FLASH_WILDCARD),
                  "/clientaccesspolicy.xml": xml_route(SILVERLIGHT_WILDCARD)}
        rec, stdout, reqs = self.run_scribe(routes, POLICY)
        self.assertEqual([r["path"] for r in reqs], ["/crossdomain.xml", "/clientaccesspolicy.xml"])
        self.assertNotIn("CVE-", stdout)
        self.assertEqual(rec["verdict"], "vulnerable")
        finds = self.findings(rec)
        self.assertEqual([f["id"] for f in finds], ["flash-wildcard", "silverlight-wildcard"])
        by_id = {f["id"]: f for f in finds}
        self.assertEqual(mapped_id("http-cross-domain", by_id["flash-wildcard"]["id"]),
                         "SCRIBE-HTTP-CROSS-DOMAIN-FLASH-WILDCARD")
        self.assertEqual(mapped_id("http-cross-domain", by_id["silverlight-wildcard"]["id"]),
                         "SCRIBE-HTTP-CROSS-DOMAIN-SILVERLIGHT-WILDCARD")
        self.assertEqual(by_id["flash-wildcard"]["metadata"], {
            "schema_version": 1, "document_type": "crossdomain", "wildcard_origin": True,
            "applicable_grant_count": 1, "policy_id": "legacy-browser-policy",
            "vantage_class": "external", "policy_match": True})
        self.assertEqual(by_id["silverlight-wildcard"]["metadata"], {
            "schema_version": 1, "document_type": "clientaccesspolicy", "wildcard_origin": True,
            "applicable_grant_count": 1, "policy_id": "legacy-browser-policy",
            "vantage_class": "external", "policy_match": True})
        data = rec["output"]["data"]
        self.assertEqual(data["module"]["id"], "http-cross-domain")
        self.assertEqual(data["assessment"]["outcome"], "matched")

    def test_03_no_policy_retains_inventory_only(self):
        routes = {"/crossdomain.xml": xml_route(FLASH_WILDCARD),
                  "/clientaccesspolicy.xml": xml_route(SILVERLIGHT_WILDCARD)}
        for args in (None, {}, {"policy_id": "p", "vantage_class": "external"},
                     {**POLICY, "require_no_wildcard_origins": False}):
            with self.subTest(args=args):
                rec, _, _ = self.run_scribe(routes, args)
                self.assertEqual(rec["verdict"], "unknown")
                self.assertEqual(self.findings(rec), [])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")

    def test_04_restrictive_none_and_missing_policies_no_findings(self):
        restrictive = """<?xml version="1.0"?>
<cross-domain-policy>
  <site-control permitted-cross-domain-policies="none"/>
  <allow-access-from domain="*"/>
</cross-domain-policy>
"""
        rec, _, _ = self.run_scribe({"/crossdomain.xml": xml_route(restrictive),
                                     "/clientaccesspolicy.xml": NOT_FOUND}, POLICY)
        self.assertEqual(self.findings(rec), [])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")

        rec, _, _ = self.run_scribe({"/crossdomain.xml": NOT_FOUND,
                                     "/clientaccesspolicy.xml": NOT_FOUND}, POLICY)
        self.assertEqual(self.findings(rec), [])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")

    def test_flash_meta_policy_or_socket_only_grant_is_unconfirmed(self):
        header = xml_route(FLASH_WILDCARD)
        header["headers"].append(["X-Permitted-Cross-Domain-Policies", "none"])
        socket_only = xml_route(FLASH_WILDCARD.replace('domain="*"', 'domain="*" to-ports="8001"'))
        duplicate = xml_route(FLASH_WILDCARD.replace('<allow-access-from', '<site-control permitted-cross-domain-policies="none"/><allow-access-from'))
        for route in (header, socket_only, duplicate):
            rec, _, _ = self.run_scribe({"/crossdomain.xml": route, "/clientaccesspolicy.xml": NOT_FOUND}, POLICY)
            self.assertEqual(self.findings(rec), [])

    def test_05_scoped_and_commented_wildcards_no_findings(self):
        body = """<?xml version="1.0"?>
<cross-domain-policy>
  <!-- <allow-access-from domain="*"/> -->
  <site-control permitted-cross-domain-policies="master-only"/>
  <allow-access-from domain="*.example.com" secure="true"/>
  <allow-access-from domain="api.example.com" to-ports="443,8443"/>
</cross-domain-policy>
"""
        rec, _, _ = self.run_scribe({"/crossdomain.xml": xml_route(body),
                                     "/clientaccesspolicy.xml": NOT_FOUND}, POLICY)
        self.assertEqual(self.findings(rec), [])

    def test_06_flash_header_only_wildcard_no_finding(self):
        body = """<?xml version="1.0"?>
<cross-domain-policy>
  <allow-http-request-headers-from domain="*" headers="*"/>
</cross-domain-policy>
"""
        rec, _, _ = self.run_scribe({"/crossdomain.xml": xml_route(body),
                                     "/clientaccesspolicy.xml": NOT_FOUND}, POLICY)
        self.assertEqual(self.findings(rec), [])

    def test_07_silverlight_requires_grant_in_same_policy(self):
        no_grant = """<?xml version="1.0"?>
<access-policy><cross-domain-access><policy>
  <allow-from><domain uri="*"/></allow-from>
</policy></cross-domain-access></access-policy>
"""
        rec, _, _ = self.run_scribe({"/crossdomain.xml": NOT_FOUND,
                                     "/clientaccesspolicy.xml": xml_route(no_grant)}, POLICY)
        self.assertEqual(self.findings(rec), [])

        disjoint = """<?xml version="1.0"?>
<access-policy><cross-domain-access>
  <policy><allow-from><domain uri="*"/></allow-from></policy>
  <policy><allow-from><domain uri="https://app.example.net"/></allow-from>
  <grant-to><resource path="/api" include-subpaths="false"/></grant-to></policy>
</cross-domain-access></access-policy>
"""
        rec, _, _ = self.run_scribe({"/crossdomain.xml": NOT_FOUND,
                                     "/clientaccesspolicy.xml": xml_route(disjoint)}, POLICY)
        self.assertEqual(self.findings(rec), [])

    def test_08_silverlight_scheme_wildcards_count(self):
        body = """<?xml version="1.0"?>
<access-policy><cross-domain-access><policy>
  <allow-from http-methods="GET,POST"><domain uri="http://"/><domain uri="https://*"/><domain uri="https://app.example.net:8443"/></allow-from>
  <grant-to><resource path="/api" include-subpaths="false"/></grant-to>
</policy></cross-domain-access></access-policy>
"""
        rec, _, _ = self.run_scribe({"/crossdomain.xml": NOT_FOUND,
                                     "/clientaccesspolicy.xml": xml_route(body)}, POLICY)
        finds = self.findings(rec)
        self.assertEqual([f["id"] for f in finds], ["silverlight-wildcard"])
        self.assertEqual(finds[0]["metadata"]["applicable_grant_count"], 2)

    def test_09_trailing_and_duplicate_flash_wildcards_counted(self):
        lines = ['<?xml version="1.0"?>', "<cross-domain-policy>"]
        lines += [f'  <allow-access-from domain="svc{i}.example.com"/>' for i in range(1, 19)]
        lines += ['  <allow-access-from domain="*.com"/>',
                  '  <allow-access-from domain="*"/>',
                  '  <allow-access-from domain="*"/>',
                  "</cross-domain-policy>"]
        rec, _, _ = self.run_scribe({"/crossdomain.xml": xml_route("\n".join(lines)),
                                     "/clientaccesspolicy.xml": NOT_FOUND}, POLICY)
        finds = self.findings(rec)
        self.assertEqual([f["id"] for f in finds], ["flash-wildcard"])
        self.assertEqual(finds[0]["metadata"]["applicable_grant_count"], 2)

    def test_10_malformed_policy_arg_fails_before_io(self):
        routes = {"/crossdomain.xml": xml_route(FLASH_WILDCARD), "/clientaccesspolicy.xml": NOT_FOUND}
        self.server.configure(routes)
        cmd = [str(SCRIBE_CLI), "--dialect", "sirius", "--script", str(SCRIPT_PATH),
               "--host", "127.0.0.1", "--port", str(self.server.port), "--protocol", "tcp",
               "--args", json.dumps({**POLICY, "vantage_class": "sideways"})]
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        rec = json.loads(proc.stdout.splitlines()[0])
        self.assertEqual(rec["status"], "error")
        self.assertIn("invalid args", rec["error"])
        _, reqs = self.server.snapshot()
        self.assertEqual(reqs, [])
        self.assertEqual(self.findings(rec), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
