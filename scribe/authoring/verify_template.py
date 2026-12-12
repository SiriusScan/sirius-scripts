#!/usr/bin/env python3
"""Offline/loopback verification harness for scribe/authoring/observation_template.lua.

Composes temporary fixture descriptors from observation_template.lua via compose.py and
executes them through the real scribe-cli binary against local ephemeral loopback servers
with exact HTTP request counters. Leaves no temporary files in the repository.
"""

from __future__ import annotations

import argparse
import http.server
import json
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

AUTHORING_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = AUTHORING_DIR / "observation_template.lua"
DEFAULT_SCRIBE_CLI = AUTHORING_DIR.parents[2] / "scribe-cli"

sys.dont_write_bytecode = True
sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


class CountingHTTPServer:
    """Ephemeral 127.0.0.1 HTTP server with an exact request counter."""

    def __init__(self) -> None:
        self.count = 0
        self.lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def version_string(self) -> str:
                return "Fixture-HTTPD/1.2.3"

            def do_GET(self) -> None:  # noqa: N802
                with parent.lock:
                    parent.count += 1
                if self.path == "/flag":
                    body = b"fixture-marker:exposed\n"
                    self.send_response(200)
                    self.send_header("X-Fixture-Flag", "exposed")
                    self.send_header("Set-Cookie", "sid=supersecretcookie; HttpOnly")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b"ok-body-" + (b"x" * 2048)
                self.send_response(200)
                self.send_header("X-Service-Hint", "fixture-http")
                self.send_header("Set-Cookie", "sid=shouldneverleak")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_HEAD(self) -> None:  # noqa: N802
                with parent.lock:
                    parent.count += 1
                self.send_response(200)
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def reset(self) -> int:
        with self.lock:
            prev = self.count
            self.count = 0
            return prev

    def get_count(self) -> int:
        with self.lock:
            return self.count

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def reserve_closed_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def run_scribe(scribe_cli: Path, argv: list[str]) -> tuple[int, list[dict[str, Any]], str]:
    proc = subprocess.run(
        [str(scribe_cli), *argv],
        capture_output=True,
        text=True,
        check=False, timeout=20,
    )
    records: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return proc.returncode, records, proc.stderr.strip()


# --- Controlled test-only fixture specs (never written into the repository) ---

HTTP_FIXTURE_SPEC = """
local MODULE_SPEC = {
  id = "fixture-http-observer",
  name = "Fixture HTTP Read-Only Observer",
  transport = "tcp",
  capabilities = { "http.get", "http.head" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "http", "https" },
    products = { "fixture-httpd" },
    advisory_ports = { 80, 443 },
  },
  limits = {
    max_requests = 2,
    max_read_bytes = 512,
    max_string_bytes = 200,
    max_output_bytes = 4096,
  },
  validate_args = function(args)
    if args.path ~= nil and type(args.path) ~= "string" then
      return false, "path must be a string"
    end
    return true
  end,
  observe = function(ctx)
    local path = ctx.args.path or "/"
    local resp = ctx.http_get(path)
    if not resp.ok then
      return {
        identity = {
          confidence = "none",
          basis = "No HTTP response received.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "unavailable",
          confidence = "none",
          summary = "HTTP observation failed to obtain a response.",
        },
        reason = {
          code = "request_failed",
          detail = resp.error or "HTTP request failed.",
        },
      }
    end

    local server = resp.header_first("server") or ""
    local product, version = server:match("^([%w%-_]+)/([%d%.]+)")
    local signals = {}
    if server ~= "" then
      signals[#signals + 1] = "server_header_present"
    end
    if resp.has_header("x-service-hint") then
      signals[#signals + 1] = "fixture_service_hint"
    end

    local flag = resp.header_first("x-fixture-flag")
    if flag == "exposed" then
      return {
        identity = {
          service = "http",
          product = product and product:lower() or nil,
          version = version,
          confidence = product and "high" or "low",
          signals = signals,
          basis = "Observed HTTP status and Server product token.",
        },
        assessment = {
          verdict = "vulnerable",
          outcome = "matched",
          confidence = "high",
          summary = "Fixture exposed marker observed over HTTP.",
          observations = {
            http_status = resp.status,
            body_truncated = resp.body_truncated,
            cookie_header_seen = resp.has_header("set-cookie"),
          },
        },
        findings = {
          {
            id = "fixture-http-exposed-marker",
            title = "Controlled fixture exposed marker",
            severity = "info",
            evidence = "Observed X-Fixture-Flag=exposed on " .. path,
            metadata = { http_status = resp.status },
          },
        },
      }
    end

    return {
      identity = {
        service = "http",
        product = product and product:lower() or nil,
        version = version,
        confidence = product and "medium" or "low",
        signals = signals,
        basis = "Observed HTTP status and Server product token.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = "medium",
        summary = "Read-only HTTP service observation recorded without vulnerability assertion.",
        observations = {
          http_status = resp.status,
          body_bytes = resp.body_bytes,
          body_truncated = resp.body_truncated,
          cookie_header_seen = resp.has_header("set-cookie"),
        },
      },
      reason = {
        code = "observation_only",
        detail = "Read-only observation records service metadata without asserting a vulnerability verdict.",
      },
    }
  end,
}
"""

def main() -> int:
    parser = argparse.ArgumentParser(description="Verify scribe/authoring observation template against scribe-cli.")
    parser.add_argument("--scribe-cli", type=Path, default=DEFAULT_SCRIBE_CLI, help="Path to scribe-cli executable")
    args = parser.parse_args()

    scribe_cli = args.scribe_cli.resolve()
    if not scribe_cli.is_file():
        print(f"ERROR: scribe-cli not found at {scribe_cli}", file=sys.stderr)
        return 2

    results: list[tuple[str, str]] = []

    def check(test_id: str, condition: bool, detail: str) -> None:
        if not condition:
            raise AssertionError(f"[{test_id}] FAILED: {detail}")
        results.append((test_id, detail))

    http_srv = CountingHTTPServer()
    closed_port = reserve_closed_tcp_port()

    try:
        with tempfile.TemporaryDirectory(prefix="scribe-authoring-verify-") as tmp:
            tmp_dir = Path(tmp)

            def write_fixture(name: str, spec_src: str, transport: str | None = None) -> Path:
                out = tmp_dir / name
                out.write_text(
                    compose.compose_source(spec_src, template_path=TEMPLATE_PATH, transport=transport),
                    encoding="utf-8",
                )
                return out

            # --- 1. Template itself ---
            rc, recs, _ = run_scribe(scribe_cli, ["--check", "--dialect", "sirius", "--script", str(TEMPLATE_PATH)])
            check("T01", rc == 0 and recs[0]["status"] == "checked", "observation_template.lua passes --check")

            rc, recs, _ = run_scribe(scribe_cli, ["--list-modules", "--dialect", "sirius", "--script", str(TEMPLATE_PATH)])
            check(
                "T02",
                rc == 0 and recs[0]["match"] == {"protocols": ["tcp"]} and recs[0]["warnings"] == [],
                "observation_template.lua passes --list-modules with zero warnings",
            )

            rc, recs, _ = run_scribe(
                scribe_cli,
                ["--plan", "--dialect", "sirius", "--script", str(TEMPLATE_PATH), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"],
            )
            check(
                "T03",
                rc == 0 and recs[0]["status"] == "skipped" and recs[0]["output"]["skip_reason"].startswith("plan: would run"),
                "observation_template.lua passes --plan on off-port unknown service",
            )

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                ["--dialect", "sirius", "--script", str(TEMPLATE_PATH), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"],
            )
            check(
                "T04",
                rc == 0
                and recs[0]["status"] == "skipped"
                and recs[0]["verdict"] == "unknown"
                and "code=dispatch_disabled" in recs[0]["output"].get("logs", "")
                and http_srv.get_count() == 0,
                f"template default disabled skips with 0 requests (hits={http_srv.get_count()})",
            )

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(TEMPLATE_PATH),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--args", '{"dispatch_mode":"permissive"}',
                ],
            )
            data = recs[0]["output"]["data"]
            check(
                "T05",
                rc == 0
                and recs[0]["status"] == "completed"
                and recs[0]["verdict"] == "unknown"
                and data["reason"]["code"] == "template_unimplemented"
                and data["io"]["requests_attempted"] == 0
                and http_srv.get_count() == 0,
                "template permissive returns template_unimplemented with 0 requests",
            )

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(TEMPLATE_PATH),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--args", '{"dispatch_mode":"bogus"}',
                ],
            )
            check(
                "T06",
                rc != 0
                and recs[0]["status"] == "error"
                and recs[0]["verdict"] == "unknown"
                and "unsupported dispatch_mode" in recs[0].get("error", "")
                and http_srv.get_count() == 0,
                "template fails clearly on unsupported dispatch_mode with 0 requests",
            )

            # --- 2. Composed HTTP fixture ---
            http_script = write_fixture("fixture-http.lua", HTTP_FIXTURE_SPEC)
            compose.verify_with_scribe(scribe_cli, http_script)
            check("H01", True, "composed HTTP fixture passes --check and --list-modules")

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                ["--dialect", "sirius", "--script", str(http_script), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"],
            )
            d = recs[0]["output"]["data"]
            raw_json = json.dumps(recs[0])
            check(
                "H02",
                rc == 0
                and recs[0]["status"] == "completed"
                and recs[0]["verdict"] == "unknown"
                and http_srv.get_count() == 1
                and d["module"]["dispatch_mode"] == "permissive"
                and "service" not in d["identity"]["supplied"]
                and d["identity"]["observed"]["service"] == "http"
                and d["identity"]["observed"]["product"] == "fixture-httpd"
                and d["identity"]["observed"]["version"] == "1.2.3"
                and d["assessment"]["outcome"] == "observed"
                and d["assessment"]["observations"]["body_truncated"] is True
                and d["reason"]["status"] == "unknown"
                and d["reason"]["code"] == "observation_only"
                and d["io"]["requests_attempted"] == 1
                and d["io"]["requests_succeeded"] == 1
                and "shouldneverleak" not in raw_json
                and "ok-body-" not in raw_json,
                f"permissive off-port unknown-service HTTP runs (hits={http_srv.get_count()}, separated identity/assessment/reason, no raw leak)",
            )

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(http_script),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--service", "unknown",
                ],
            )
            check("H03", rc == 0 and recs[0]["status"] == "completed" and http_srv.get_count() == 1, "permissive runs on explicit service=unknown")

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(http_script),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--args", '{"dispatch_mode":"disabled"}',
                ],
            )
            check(
                "H04",
                rc == 0 and recs[0]["status"] == "skipped" and "code=dispatch_disabled" in recs[0]["output"].get("logs", "") and http_srv.get_count() == 0,
                "explicit disabled skips with 0 HTTP requests",
            )

            for tid, extra, expected_code in [
                ("H05", [], "code=identity_missing"),
                ("H06", ["--service", "unknown"], "code=identity_missing"),
                ("H07", ["--service", "ssh"], "code=identity_mismatch"),
            ]:
                http_srv.reset()
                rc, recs, _ = run_scribe(
                    scribe_cli,
                    [
                        "--dialect", "sirius", "--script", str(http_script),
                        "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                        *extra,
                        "--args", '{"dispatch_mode":"identity-filtered"}',
                    ],
                )
                check(
                    tid,
                    rc == 0 and recs[0]["status"] == "skipped" and expected_code in recs[0]["output"].get("logs", "") and http_srv.get_count() == 0,
                    f"identity-filtered skips ({expected_code}) with 0 HTTP requests",
                )

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(http_script),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--service", "HTTP",
                    "--args", '{"dispatch_mode":"identity-filtered"}',
                ],
            )
            check(
                "H08",
                rc == 0 and recs[0]["status"] == "completed" and http_srv.get_count() == 1 and recs[0]["output"]["data"]["module"]["dispatch_mode"] == "identity-filtered",
                "identity-filtered matches service=HTTP on off-port target (1 request)",
            )

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(http_script),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--product", "Fixture-HTTPD",
                    "--args", '{"dispatch_mode":"identity-filtered"}',
                ],
            )
            check("H09", rc == 0 and recs[0]["status"] == "completed" and http_srv.get_count() == 1, "identity-filtered matches product=Fixture-HTTPD (1 request)")

            for tid, extra, expected_log in [
                ("H10", ["--state", "closed"], "code=endpoint_closed"),
                ("H11", ["--state", "filtered"], "code=endpoint_filtered"),
                ("H12", ["--state", "closed|filtered"], "code=endpoint_closed_or_filtered"),
            ]:
                http_srv.reset()
                rc, recs, _ = run_scribe(
                    scribe_cli,
                    ["--dialect", "sirius", "--script", str(http_script), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp", *extra],
                )
                check(
                    tid,
                    rc == 0 and recs[0]["status"] == "skipped" and expected_log in recs[0]["output"].get("logs", "") and http_srv.get_count() == 0,
                    f"state guard skips ({expected_log}) with 0 HTTP requests",
                )

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                ["--dialect", "sirius", "--script", str(http_script), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "udp"],
            )
            check("H13", rc == 0 and recs[0]["status"] == "skipped" and http_srv.get_count() == 0, "protocol mismatch (udp on tcp module) skips with 0 requests")

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                ["--dialect", "sirius", "--script", str(http_script), "--host", "127.0.0.1", "--port", "0", "--protocol", "tcp"],
            )
            check(
                "H14",
                rc == 0 and recs[0]["status"] == "skipped" and "code=invalid_port" in recs[0]["output"].get("logs", "") and http_srv.get_count() == 0,
                "invalid/host-only port=0 skips with 0 requests",
            )

            for tid, bad_args in [("H15", '{"dispatch_mode":"aggressive"}'), ("H16", '{"dispatch_mode":42}')]:
                http_srv.reset()
                rc, recs, _ = run_scribe(
                    scribe_cli,
                    [
                        "--dialect", "sirius", "--script", str(http_script),
                        "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                        "--args", bad_args,
                    ],
                )
                check(
                    tid,
                    rc != 0 and recs[0]["status"] == "error" and "unsupported dispatch_mode" in recs[0].get("error", "") and http_srv.get_count() == 0,
                    f"unsupported dispatch_mode ({bad_args}) fails clearly with 0 requests",
                )

            rc, recs, _ = run_scribe(
                scribe_cli,
                ["--dialect", "sirius", "--script", str(http_script), "--host", "127.0.0.1", "--port", str(closed_port), "--protocol", "tcp"],
            )
            d = recs[0]["output"]["data"]
            check(
                "H17",
                rc == 0
                and recs[0]["status"] == "completed"
                and recs[0]["verdict"] == "unknown"
                and d["assessment"]["outcome"] == "unavailable"
                and d["reason"]["code"] == "request_failed"
                and d["io"]["requests_attempted"] == 1
                and d["io"]["requests_failed"] == 1,
                "refused loopback port returns structured unavailable/request_failed",
            )

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(http_script),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--args", '{"path":"/flag"}',
                ],
            )
            d = recs[0]["output"]["data"]
            check(
                "H18",
                rc == 0
                and recs[0]["status"] == "completed"
                and recs[0]["verdict"] == "vulnerable"
                and d["reason"]["status"] == "none"
                and d["reason"]["code"] == "assessed"
                and len(recs[0]["output"].get("findings", [])) == 1
                and "supersecretcookie" not in json.dumps(recs[0]),
                "affirmative finding + verdict=vulnerable separates reason(status=none) and emits no cookies",
            )

            lua_proto_guard = write_fixture(
                "lua-proto-guard.lua",
                """-- scribe: {"match":{}}
local MODULE_SPEC = {
  id = "lua-proto-guard", name = "Lua Protocol Guard", transport = "tcp",
  capabilities = { "http.get" },
  observe = function(ctx) ctx.http_get("/") return {} end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(lua_proto_guard),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "udp",
                ],
            )
            check(
                "H19",
                rc == 0
                and recs[0]["status"] == "skipped"
                and "code=protocol_mismatch" in recs[0]["output"].get("logs", "")
                and http_srv.get_count() == 0,
                "Lua rule enforces protocol_mismatch guard independently of planner with 0 requests",
            )

            head_fixture = write_fixture(
                "fixture-head.lua",
                """
local MODULE_SPEC = {
  id = "fixture-http-head", name = "Fixture HEAD", transport = "tcp",
  capabilities = { "http.head" },
  observe = function(ctx)
    local resp = ctx.http_head("/")
    return {
      identity = { service = resp.ok and "http" or nil, confidence = resp.ok and "low" or "none" },
      assessment = {
        verdict = "unknown", outcome = resp.ok and "observed" or "unavailable",
        confidence = resp.ok and "low" or "none",
        summary = "HEAD observation completed.",
        observations = { http_status = resp.status, body_bytes = resp.body_bytes },
      },
      reason = { code = "observation_only", detail = "HEAD metadata only." },
    }
  end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                ["--dialect", "sirius", "--script", str(head_fixture), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"],
            )
            obs = recs[0]["output"]["data"]["assessment"]["observations"]
            check(
                "H20",
                rc == 0 and recs[0]["status"] == "completed" and obs["http_status"] == 200 and obs["body_bytes"] == 0 and http_srv.get_count() == 1,
                "http.head capability succeeds with empty body (1 request)",
            )

            # Missing scores on older engines preserve coverage; patched engines can filter.
            reports_confidence = False
            for label, score in [("missing", None), ("weak", 0.25), ("strong", 0.95)]:
                http_srv.reset()
                facts = {"host": "127.0.0.1", "port": http_srv.port, "protocol": "tcp", "product": "different-product"}
                if score is not None:
                    facts["confidence"] = score
                fact_file = tmp_dir / "one-endpoint.json"
                fact_file.write_text(json.dumps([facts]))
                rc, records, _ = run_scribe(scribe_cli, [
                    "--dialect", "sirius", "--script", str(http_script), "--facts", str(fact_file),
                    "--args", '{"skip_conflicting_product_at":0.8}'])
                result = records[0]
                if label == "weak" and result["status"] == "completed":
                    reports_confidence = result["output"]["data"]["identity"]["supplied"].get("confidence") == score
                skip = label == "strong" and reports_confidence
                expected_status = "skipped" if skip else "completed"
                check("confidence-" + label, rc == 0 and result["status"] == expected_status
                      and http_srv.get_count() == (0 if skip else 1), "request count matches confidence decision")

            fact_spec = """
local MODULE_SPEC = {
  id = "endpoint-facts", name = "Endpoint fact observation", transport = "any",
  capabilities = {}, limits = { max_requests = 0 },
  dispatch = { default_mode = "permissive" },
  observe = function(ctx)
    return {
      identity = { confidence = "none", basis = "Supplied facts only." },
      assessment = { verdict = "unknown", outcome = "observed", confidence = "none",
        summary = "Read supplied protocol.", observations = { protocol = ctx.target.protocol } },
      reason = { code = "supplied_facts", detail = "Read the supplied endpoint facts." },
    }
  end,
}
"""
            fact_module = write_fixture("endpoint-facts.lua", fact_spec)
            rc, recs, _ = run_scribe(scribe_cli, ["--list-modules", "--dialect", "sirius", "--script", str(fact_module)])
            check("facts-planner", rc == 0 and recs[0]["match"] == {"protocols": ["tcp", "udp"]},
                  "the composer advertises both endpoint protocols for supplied facts")
            endpoint = ["--host", "127.0.0.1", "--port", str(http_srv.port)]
            for proto in ("tcp", "udp"):
                http_srv.reset()
                rc, recs, _ = run_scribe(scribe_cli, ["--script", str(fact_module), "--dialect", "sirius",
                                                      *endpoint, "--protocol", proto])
                data = recs[0].get("output", {}).get("data", {})
                check("facts-" + proto, rc == 0 and data.get("io", {}).get("max_requests") == 0
                      and data["io"]["requests_attempted"] == 0
                      and data["assessment"]["observations"]["protocol"] == proto and http_srv.get_count() == 0,
                      "read supplied " + proto + " facts with a zero request budget")
            for label, change, expected_error in (
                ("capability", ('capabilities = {}', 'capabilities = { "http.get" }'), "incompatible with transport"),
                ("budget", ("max_requests = 0", "max_requests = 1"), "max_requests"),
            ):
                invalid = write_fixture("invalid-facts-" + label + ".lua", fact_spec.replace(*change))
                rc, recs, _ = run_scribe(scribe_cli, ["--script", str(invalid), "--dialect", "sirius", *endpoint])
                check("facts-invalid-" + label, rc != 0 and recs[0]["status"] == "error"
                      and expected_error in recs[0].get("error", "") and http_srv.get_count() == 0,
                      "reject an incompatible " + label + " before contacting the endpoint")

            # Stock CLIs omit optional embedder fields. Check the adapter with a
            # representative host response, including a prefix shorter than its cap.
            view_assertions = """
local limits = { max_read_bytes = 4 }
local tls = { subject = string.rep("s", 2048), issuer = string.rep("i", 2049) }
local view = build_http_view({ status = 200, body = "abc", truncated = true, tls = tls }, limits)
local subject, state = view.certificate_name("subject")
assert(subject == tls.subject and state == "complete")
local issuer, issuer_state = view.certificate_name("issuer")
assert(issuer == nil and issuer_state == "oversized")
assert(view.body_truncated and view.body_slice == "abc")
local http = build_http_view({ status = 200, body = "abc" }, limits)
local absent, absent_state = http.certificate_name("subject")
assert(absent == nil and absent_state == "unavailable")
assert(not http.body_truncated)
"""
            view_fixture = write_fixture("http-view.lua", view_assertions + fact_spec)
            rc, recs, _ = run_scribe(scribe_cli, ["--script", str(view_fixture), "--dialect", "sirius",
                                                  *endpoint, "--protocol", "tcp"])
            check("http-host-metadata", rc == 0 and recs[0]["status"] == "completed",
                  "preserve host truncation and expose only complete bounded certificate names")

            cert_view_assertions = """
local sha = string.rep("a", 64)
local spki = string.rep("b", 64)
local cert_view = build_certificate_chain_view({
  observation_complete = true,
  observed_at_unix = 1750000000,
  tls_version = "TLS 1.3",
  tls_version_code = 772,
  cipher_suite = "TLS_AES_128_GCM_SHA256",
  sni = "fixture.example.test",
  expected_name = "fixture.example.test",
  expected_name_type = "dns",
  chain_length = 1,
  chain_truncated = false,
  trust = { store_id = "custom", store_available = true, evaluated = true, verified = true, path_trusted = true },
  name_check = { evaluated = true, matched = true, error = "" },
  chain_order = { ordered = true, first_bad_position = -1 },
  extra_certs = { evaluated = true, has_extra = false, first_extra_position = -1, extra_count = 0 },
  constraints = { violated = false, first_position = -1, reasons = {} },
  ocsp = { must_staple_required = false, staple_present = false, staple_verified = false, staple_fresh = false, staple_status = "none", revocation_time_unix = 0 },
  certificates = {{
    chain_position = 0, subject_dn = "CN=fixture.example.test", issuer_dn = "CN=Fixture CA",
    sha256 = sha, spki_sha256 = spki, serial_hex = "01",
    not_before_unix = 1740000000, not_after_unix = 1760000000,
    key_algorithm = "ECDSA", key_bits = 256, signature_algorithm = "ECDSA-SHA256", weak_signature_hash = "",
    is_ca = false, basic_constraints_valid = true, self_issued = false, self_signed = false,
    is_trust_anchor = false, has_eku = true, eku_allows_server_auth = true,
    dns_san_count = 1, ip_san_count = 0, embedded_nul_in_cn = false, roca_vulnerable = false,
  }},
})
assert(cert_view.ok and cert_view.complete and cert_view.certificate_count() == 1)
assert(cert_view.leaf().sha256 == sha and cert_view.leaf().spki_sha256 == spki)
assert(cert_view.certificate(2) == nil)
local bad_view = build_certificate_chain_view({ observation_complete = true, observed_at_unix = 1750000000, chain_truncated = true, certificates = {} })
assert(bad_view.ok and not bad_view.complete and bad_view.leaf() == nil)
local ok_bad_opt = pcall(validate_tls_chain_options, { certificate = {} })
assert(not ok_bad_opt)
local ok_good_opt, cleaned = pcall(validate_tls_chain_options, { trust_store_mode = "none", sni = "fixture.example.test", known_shared_key_record_id = "vendor-rec-1" })
assert(ok_good_opt and cleaned.trust_store_mode == "none" and cleaned.sni == "fixture.example.test" and cleaned.known_shared_key_record_id == "vendor-rec-1")
assert(cert_view.known_shared_key.evaluated == false and cert_view.known_shared_key.status == "no_trusted_records")
"""
            cert_view_fixture = write_fixture("cert-chain-view.lua", cert_view_assertions + fact_spec)
            rc, recs, _ = run_scribe(scribe_cli, ["--script", str(cert_view_fixture), "--dialect", "sirius",
                                                  *endpoint, "--protocol", "tcp"])
            check("tls-cert-chain-accessor", rc == 0 and recs[0]["status"] == "completed",
                  "validate bounded tls.certificate_chain view and reject forged options")

            # --- 5. Guardrail & clear-failure fixtures ---
            bad_post = write_fixture(
                "bad-post.lua",
                """
local MODULE_SPEC = {
  id = "bad-post", name = "Bad Post", transport = "tcp",
  capabilities = { "http.post" },
  observe = function() return {} end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(bad_post), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            check(
                "G01",
                rc != 0 and recs[0]["status"] == "error" and "unsupported or non-read-only capability: http.post" in recs[0].get("error", "") and http_srv.get_count() == 0,
                "mutating capability http.post rejected clearly with 0 requests",
            )

            restricted_modes = write_fixture(
                "restricted-modes.lua",
                """
local MODULE_SPEC = {
  id = "restricted-modes", name = "Restricted", transport = "tcp",
  capabilities = { "http.get" },
  dispatch = { default_mode = "permissive", allowed_modes = { "disabled", "permissive" } },
  identity = { services = { "http" } },
  observe = function(ctx) ctx.http_get("/") return {} end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(restricted_modes),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--args", '{"dispatch_mode":"identity-filtered"}',
                ],
            )
            check(
                "G02",
                rc != 0 and recs[0]["status"] == "error" and "not supported by module" in recs[0].get("error", "") and http_srv.get_count() == 0,
                "mode excluded from allowed_modes fails clearly with 0 requests",
            )

            no_identity = write_fixture(
                "no-identity.lua",
                """
local MODULE_SPEC = {
  id = "no-identity", name = "No Identity", transport = "tcp",
  capabilities = { "http.get" },
  observe = function(ctx) ctx.http_get("/") return {} end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(no_identity),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--args", '{"dispatch_mode":"identity-filtered"}',
                ],
            )
            check(
                "G03",
                rc != 0 and recs[0]["status"] == "error" and "requires declared identity.services or identity.products" in recs[0].get("error", "") and http_srv.get_count() == 0,
                "identity-filtered without declared identity fails clearly with 0 requests",
            )

            auth_header_hook = write_fixture(
                "auth-header.lua",
                """
local MODULE_SPEC = {
  id = "auth-header", name = "Auth Header", transport = "tcp",
  capabilities = { "http.get" },
  observe = function(ctx)
    ctx.http_get("/", { Authorization = "Bearer secret-token" })
    return {}
  end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(auth_header_hook), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            check(
                "G04",
                rc != 0 and recs[0]["status"] == "error" and "forbidden request header 'authorization'" in recs[0].get("error", "") and http_srv.get_count() == 0,
                "outbound Authorization header blocked before dialing (0 requests)",
            )

            budget_hook = write_fixture(
                "budget-hook.lua",
                """
local MODULE_SPEC = {
  id = "budget-hook", name = "Budget Hook", transport = "tcp",
  capabilities = { "http.get" },
  limits = { max_requests = 1 },
  observe = function(ctx)
    local r1 = ctx.http_get("/")
    local r2 = ctx.http_get("/second")
    return {
      identity = { confidence = "none" },
      assessment = {
        verdict = "unknown", outcome = "observed", confidence = "none",
        summary = "Tested request budget.",
        observations = { first_ok = r1.ok, second_ok = r2.ok, second_code = r2.error_code },
      },
      reason = { code = "budget_exhausted", detail = "Second request blocked by max_requests." },
    }
  end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(budget_hook), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            obs = recs[0]["output"]["data"]["assessment"]["observations"]
            check(
                "G05",
                rc == 0 and obs["first_ok"] is True and obs["second_ok"] is False and obs["second_code"] == "request_budget_exceeded" and http_srv.get_count() == 1,
                "max_requests=1 caps network traffic at 1 request",
            )

            raw_copy_hook = write_fixture(
                "raw-copy.lua",
                """
local MODULE_SPEC = {
  id = "raw-copy", name = "Raw Copy", transport = "tcp",
  capabilities = {},
  observe = function()
    return {
      assessment = { verdict = "unknown", outcome = "observed", observations = { raw_body = "leaked" } },
    }
  end,
}
""",
            )
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(raw_copy_hook), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            check(
                "G06",
                rc != 0 and recs[0]["status"] == "error" and "forbidden output key 'raw_body'" in recs[0].get("error", ""),
                "forbidden output key raw_body rejected clearly",
            )

            redact_hook = write_fixture(
                "redact-hook.lua",
                """
local MODULE_SPEC = {
  id = "redact-hook", name = "Redact Hook", transport = "tcp",
  capabilities = {},
  limits = { max_string_bytes = 120 },
  observe = function()
    return {
      identity = {
        confidence = "low",
        signals = { "seen Bearer supersecret999 and password=hunter2 " .. string.char(255, 254) .. "end" },
      },
      assessment = {
        verdict = "unknown", outcome = "observed", confidence = "low",
        summary = "Authorization: Basic dXNlcjpwYXNz\\r\\nCookie: sid=abc123 " .. string.rep("z", 300),
      },
      reason = { code = "observation_only", detail = "Redaction check." },
    }
  end,
}
""",
            )
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(redact_hook), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            raw_json = json.dumps(recs[0])
            d = recs[0]["output"]["data"]
            check(
                "G07",
                rc == 0
                and "supersecret999" not in raw_json
                and "hunter2" not in raw_json
                and "dXNlcjpwYXNz" not in raw_json
                and "abc123" not in raw_json
                and "[REDACTED]" in d["identity"]["observed"]["signals"][1 - 1]
                and len(d["assessment"]["summary"]) <= 120,
                "inline credentials redacted and strings bounded to max_string_bytes",
            )

            contradict_hook = write_fixture(
                "contradict.lua",
                """
local MODULE_SPEC = {
  id = "contradict", name = "Contradict", transport = "tcp",
  capabilities = {},
  observe = function()
    return {
      assessment = { verdict = "not_vulnerable", outcome = "not_matched", summary = "Conflict test." },
      findings = { { id = "f1", title = "T", severity = "low" } },
    }
  end,
}
""",
            )
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(contradict_hook), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            check(
                "G08",
                rc != 0 and recs[0]["status"] == "error" and "conflicts with findings" in recs[0].get("error", ""),
                "not_vulnerable with findings rejected clearly",
            )

            undeclared_cap = write_fixture(
                "undeclared-cap.lua",
                """
local MODULE_SPEC = {
  id = "undeclared-cap", name = "Undeclared Cap", transport = "tcp",
  capabilities = { "http.get" },
  observe = function(ctx)
    ctx.http_head("/")
    return {}
  end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(undeclared_cap), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            check(
                "G10",
                rc != 0 and recs[0]["status"] == "error" and "not declared in MODULE_SPEC.capabilities" in recs[0].get("error", "") and http_srv.get_count() == 0,
                "undeclared capability rejected clearly with 0 connections",
            )

            http_srv.reset()
            rc, recs, _ = run_scribe(
                scribe_cli,
                [
                    "--dialect", "sirius", "--script", str(http_script),
                    "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp",
                    "--args", '{"path":123}',
                ],
            )
            check(
                "G11",
                rc != 0 and recs[0]["status"] == "error" and "invalid args: path must be a string" in recs[0].get("error", "") and http_srv.get_count() == 0,
                "validate_args rejects invalid module arg before dialing (0 requests)",
            )

            guard_skip = write_fixture(
                "guard-skip.lua",
                """
local MODULE_SPEC = {
  id = "guard-skip", name = "Guard Skip", transport = "tcp",
  capabilities = { "http.get" },
  guard = function(target, args, mode)
    return false, "custom_guard_skip", "Declined by module guard."
  end,
  observe = function(ctx)
    ctx.http_get("/")
    return {}
  end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(guard_skip), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            check(
                "G12",
                rc == 0 and recs[0]["status"] == "skipped" and "code=custom_guard_skip" in recs[0]["output"].get("logs", "") and http_srv.get_count() == 0,
                "custom guard hook skips cleanly with 0 requests",
            )

            tls_req = write_fixture(
                "tls-required.lua",
                """
local MODULE_SPEC = {
  id = "tls-required", name = "TLS Required", transport = "tcp",
  tls_policy = "required",
  capabilities = { "http.get" },
  observe = function(ctx) ctx.http_get("/") return {} end,
}
""",
            )
            http_srv.reset()
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(tls_req), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            check(
                "G13",
                rc == 0 and recs[0]["status"] == "skipped" and "code=tls_required" in recs[0]["output"].get("logs", "") and http_srv.get_count() == 0,
                "tls_policy='required' skips plaintext target with 0 requests",
            )

            oversized_output = write_fixture(
                "oversized-output.lua",
                """
local MODULE_SPEC = {
  id = "oversized-output", name = "Oversized Output", transport = "tcp",
  capabilities = {},
  limits = { max_output_bytes = 256 },
  observe = function()
    local obs = {}
    for i = 1, 20 do
      obs["k" .. tostring(i)] = string.rep("a", 40)
    end
    return { assessment = { verdict = "unknown", outcome = "observed", observations = obs } }
  end,
}
""",
            )
            rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(oversized_output), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp"])
            check(
                "G14",
                rc != 0 and recs[0]["status"] == "error" and "exceeds maximum byte budget" in recs[0].get("error", ""),
                "oversized output rejected clearly by max_output_bytes bound",
            )

            # A category module publishes every unique match or fails as a whole.
            family = write_fixture(
                "condition-family.lua",
                (AUTHORING_DIR / "examples" / "condition-family.spec.lua").read_text(encoding="utf-8"),
            )

            def run_family(args: dict[str, Any]) -> tuple[int, dict[str, Any]]:
                rc, recs, _ = run_scribe(scribe_cli, ["--dialect", "sirius", "--script", str(family), "--host", "127.0.0.1", "--port", str(http_srv.port), "--protocol", "tcp", "--args", json.dumps(args)])
                return rc, recs[0]

            http_srv.reset()
            for n in (0, 1, 8, 32, 33, 100, 179):
                rc, rec = run_family({"matched": n})
                ids = [f["id"] for f in rec["output"].get("findings", [])]
                check(
                    f"G15.{n}",
                    rc == 0 and rec["status"] == "completed" and len(ids) == n == len(set(ids))
                    and rec["verdict"] == ("vulnerable" if n else "unknown"),
                    f"{n} matched conditions publish {n} unique findings",
                )
            for label, args, needle in (
                ("over", {"matched": 180}, "findings exceed maximum 179 entries (180 returned); result incomplete"),
                ("repeat", {"matched": 179, "repeat_last": True}, "duplicate finding id"),
            ):
                rc, rec = run_family(args)
                check(
                    f"G16.{label}",
                    rc != 0 and rec["status"] == "error" and needle in rec.get("error", "")
                    and not rec["output"].get("findings") and rec["verdict"] == "unknown",
                    f"{label} result fails atomically with no findings and no clean verdict",
                )
            rc, rec = run_family({"matched": 1, "field_bytes": 1 << 20})
            check(
                "G17",
                rc == 0 and len(rec["output"]["findings"][0]["title"]) <= 256,
                "a 1 MiB finding field is bounded to max_string_bytes",
            )
            check("G18", http_srv.get_count() == 0, "capacity fixtures send zero requests")

            # Exercise raw response framing with in-memory bytes and no network requests.
            trace_assertions = r"""
local function chunk(payload, trailers)
  return string.format("%x\r\n", #payload) .. payload .. "\r\n0\r\n" .. trailers
end
local function expect_view(label, fields, body, complete, expected, truncated)
  local raw = "HTTP/1.1 200 OK\r\n" .. fields .. "\r\n" .. body
  local parsed = assert(parse_raw_http_response(raw, complete))
  local view = build_http_view(parsed, { max_read_bytes = 512 })
  assert(view.body_truncated == truncated, label .. ": wrong truncation state")
  assert(view.body_bytes == #expected and view.body_slice == expected, label .. ": wrong body")
end
local te = "Transfer-Encoding: chunked\r\n"
expect_view("no trailers", te, chunk("fixture", "\r\n"), true, "fixture", false)
expect_view("valid trailers", "Transfer-Encoding: ChUnKeD\r\n",
  chunk("fixture", "X-Fixture: one\r\nX-Other: two\r\n\r\n"), true, "fixture", false)
expect_view("128 trailers", te,
  chunk("fixture", string.rep("X-Fixture: a\r\n", 128) .. "\r\n"), true, "fixture", false)
expect_view("split codings, TE wins", "Transfer-Encoding: custom\r\n" .. te .. "Content-Length: 1\r\n",
  chunk("fixture", "\r\n"), true, "fixture", false)
expect_view("comma-separated codings", "Transfer-Encoding: custom, cHuNkEd\r\n",
  chunk("fixture", "\r\n"), true, "fixture", false)
expect_view("empty chunked body", te, "0\r\n\r\n", true, "", false)
expect_view("content length", "Content-Length: 7\r\n", "fixture", true, "fixture", false)
expect_view("close-delimited at EOF", "Connection: close\r\n", "fixture", true, "fixture", false)
expect_view("unframed, no EOF", "Connection: close\r\n", "fixture", false, "", true)
expect_view("chunked, no EOF", te, chunk("fixture", "\r\n"), false, "fixture", true)
expect_view("missing final chunk", te, "7\r\nfixture\r\n", true, "", true)
expect_view("empty last chunk missing final CRLF", te, "0\r\n", true, "", true)
local bad_trailers = {
  "", "X-Fixture: one\r\n", "No-Colon\r\n\r\n", "Bad Name: one\r\n\r\n",
  "X-Fixture: " .. string.char(1) .. "\r\n\r\n", "\r\nextra",
  string.rep("X-Fixture: a\r\n", 129) .. "\r\n",
}
for i, trailers in ipairs(bad_trailers) do
  expect_view("bad trailer " .. i, te, chunk("fixture", trailers), true, "", true)
end
local bad_codings = {
  "notchunked", "chunked-x", "chunked, gzip", "bad token, chunked", "chunked,",
  ",chunked", "chunked,,identity", "chunked;param=value", "identity",
}
for _, coding in ipairs(bad_codings) do
  expect_view("bad coding " .. coding, "Transfer-Encoding: " .. coding .. "\r\nContent-Length: 7\r\n",
    chunk("fixture", "\r\n"), true, "", true)
end
local _, reason = parse_raw_http_response("HTTP/1.1 200 OK\r\nBad Name: value\r\n\r\n", true)
assert(reason == "malformed_header_line")
"""
            trace_fixture = write_fixture("trace-parser.lua", trace_assertions + fact_spec)
            http_srv.reset()
            rc, recs, err = run_scribe(scribe_cli, ["--script", str(trace_fixture), "--dialect", "sirius",
                                                  *endpoint, "--protocol", "tcp"])
            detail = recs[0].get("error", err) if recs else err
            check("TRACE-parser", rc == 0 and bool(recs) and recs[0]["status"] == "completed"
                  and http_srv.get_count() == 0,
                  detail or "TRACE accepts complete framing and suppresses malformed or unframed partial bodies")

            # Verify compose.py CLI end-to-end with --check-with
            spec_file = tmp_dir / "cli-spec.lua"
            out_file = tmp_dir / "cli-composed.lua"
            spec_file.write_text(HTTP_FIXTURE_SPEC, encoding="utf-8")
            cli_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(AUTHORING_DIR / "compose.py"),
                    "--spec", str(spec_file),
                    "--output", str(out_file),
                    "--check-with", str(scribe_cli),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            check(
                "P01",
                cli_proc.returncode == 0 and out_file.is_file(),
                "compose.py CLI produces verified standalone native Scribe descriptor",
            )

    finally:
        http_srv.close()

    print(f"PASS: {len(results)}/{len(results)} verification checks succeeded against {scribe_cli}")
    for tid, detail in results:
        print(f"  [{tid}] {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
