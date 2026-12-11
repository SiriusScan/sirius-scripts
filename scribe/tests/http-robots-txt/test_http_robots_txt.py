#!/usr/bin/env python3
"""Loopback fixture harness for scribe/http-robots-txt.lua via ../scribe-cli --dialect sirius."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-robots-txt.lua"
SCRIBE_CLI = Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

POSITIVE_ROBOTS_BODY = (
    "\ufeff"
    "# Example robots exclusion fixture\r\n"
    "User-agent: *\r\n"
    "Disallow: /admin/\r\n"
    "Disallow: /admin/\r\n"
    "DISALLOW: /private/reset?token=supersecret123\r\n"
    "Disallow: /internal/backups/ # inline comment\r\n"
    "Disallow: /cgi-bin/\r\n"
    "Disallow: /staging/\r\n"
    "Disallow: /metrics/\r\n"
    "Disallow: /debug/\r\n"
    "Disallow: /drafts/\r\n"
    "Disallow: /tmp/\r\n"
    "Disallow: /exports/\r\n"
    "Disallow: /reports/\r\n"
    "Disallow: /legacy/\r\n"
    "Disallow: /v1/internal/\r\n"
    "Disallow: /v2/internal/\r\n"
    "Disallow: /v3/internal/\r\n"
    "Disallow: /v4/internal/\r\n"
    "Disallow: /v5/internal/\r\n"
    "Disallow: /v6/internal/\r\n"
    "Allow: /public/\r\n"
    "Allow: /public/docs?preview=secret_preview\r\n"
    "Crawl-delay: 10\r\n"
    "\r\n"
    "User-Agent: ExampleBot\r\n"
    "Disallow:\r\n"
    "Sitemap: https://alice:hunter2@127.0.0.1:9/sitemap.xml?api_key=xyz987\r\n"
    "Sitemap: https://example.invalid/sitemap-news.xml\r\n"
    "X-Custom-Secret: should-never-be-echoed\r\n"
).encode("utf-8")

GENERIC_HTML_BODY = (
    "<!DOCTYPE html>\n"
    "<html>\n"
    "  <head><title>Not Found</title></head>\n"
    "  <body>\n"
    "    <h1>Fallback Page</h1>\n"
    "    <p>Disallow: /fake-html-path</p>\n"
    "  </body>\n"
    "</html>\n"
).encode("utf-8")

COMMENTS_ONLY_BODY = b"# Only comments here\n   # No directives\n\n"


class FixtureServer:
    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body
        self.requests: list[tuple[str, str]] = []
        self._lock = threading.Lock()

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with parent._lock:
                    parent.requests.append((self.command, self.path))
                self.send_response(parent.status)
                for key, value in parent.headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(parent.body)))
                self.end_headers()
                if parent.body:
                    self.wfile.write(parent.body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "FixtureServer":
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()

    def snapshot_requests(self) -> list[tuple[str, str]]:
        with self._lock:
            return list(self.requests)


def run_scribe(extra_args: list[str]) -> dict[str, Any]:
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
    if proc.returncode != 0:
        raise AssertionError(
            f"scribe-cli exited {proc.returncode}\ncmd={cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if len(lines) != 1:
        raise AssertionError(f"expected 1 JSONL line, got {len(lines)}: {proc.stdout!r}")
    return json.loads(lines[0])


def assert_envelope(res: dict[str, Any], expected_requests: int = 1) -> tuple[dict[str, Any], dict[str, Any]]:
    assert res["status"] == "completed", res
    assert res["verdict"] == "unknown", res
    output = res["output"]
    assert output.get("findings") in (None, []), output
    data = output["data"]
    assert data["schema_version"] == 1, data
    assert data["module"]["id"] == "http-robots-txt", data
    assert data["io"]["requests_attempted"] == expected_requests, data["io"]
    assert data["io"]["max_requests"] == 1, data["io"]
    assessment = data["assessment"]
    assert assessment["verdict"] == "unknown", assessment
    obs = assessment["observations"]
    assert obs["inventory_only"] is True, obs
    assert obs["proves_vulnerability"] is False, obs
    assert obs["followed_paths"] is False, obs
    assert obs["added_targets"] is False, obs
    return data, obs


def run_all() -> list[dict[str, Any]]:
    report: list[dict[str, Any]] = []

    # 1a. Positive case (default max_entries = 15, rich directives + redaction + truncation)
    with FixtureServer(
        200, [("Content-Type", "text/plain; charset=utf-8")], POSITIVE_ROBOTS_BODY
    ) as srv:
        res = run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(srv.port),
                "--protocol",
                "tcp",
                "--service",
                "http",
                "--state",
                "open",
            ]
        )
        reqs = srv.snapshot_requests()
        raw_json = json.dumps(res)
        assert len(reqs) == 1 and reqs == [("GET", "/robots.txt")], reqs
        data, obs = assert_envelope(res, expected_requests=1)
        assert data["assessment"]["outcome"] == "observed", data["assessment"]
        assert data["reason"]["code"] == "inventory_only", data["reason"]
        assert obs["classification"] == "robots_txt_found", obs
        assert obs["robots_txt_present"] is True, obs
        assert obs["entries_truncated"] is True, obs
        counts = obs["counts"]
        assert counts["unique_user_agents"] == 2, counts
        assert counts["unique_disallowed_paths"] == 18, counts
        assert counts["empty_disallow_directives"] == 1, counts
        assert counts["unique_allowed_paths"] == 2, counts
        assert counts["unique_sitemaps"] == 2, counts
        assert counts["crawl_delay_directives"] == 1, counts
        assert counts["unknown_directives"] == 1, counts
        assert counts["redacted_entries"] == 3, counts
        sample = obs["sample"]
        assert len(sample["disallow"]) == 15, sample["disallow"]
        assert obs["omitted"]["disallow"] == 3, obs["omitted"]
        assert "/admin/" in sample["disallow"], sample["disallow"]
        assert "/private/reset?<redacted>" in sample["disallow"], sample["disallow"]
        assert "/public/docs?<redacted>" in sample["allow"], sample["allow"]
        assert "https://<redacted>@127.0.0.1:9/sitemap.xml?<redacted>" in sample["sitemaps"], sample["sitemaps"]
        for secret in ("supersecret123", "secret_preview", "alice", "hunter2", "xyz987", "should-never-be-echoed"):
            assert secret not in raw_json, f"secret {secret!r} leaked in output"
        report.append(
            {
                "case": "positive_default",
                "call_count": len(reqs),
                "paths": [p for _, p in reqs],
                "status": res["status"],
                "verdict": res["verdict"],
                "findings_count": len(res["output"].get("findings") or []),
                "outcome": data["assessment"]["outcome"],
                "classification": obs["classification"],
                "summary": data["assessment"]["summary"],
            }
        )

    # 1b. Positive case with explicit bounded max_entries + identity-filtered mode
    with FixtureServer(
        200, [("Content-Type", "text/plain")], POSITIVE_ROBOTS_BODY
    ) as srv:
        res = run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(srv.port),
                "--protocol",
                "tcp",
                "--service",
                "http",
                "--state",
                "open",
                "--args",
                json.dumps({"max_entries": 5, "dispatch_mode": "identity-filtered"}),
            ]
        )
        reqs = srv.snapshot_requests()
        assert len(reqs) == 1 and reqs == [("GET", "/robots.txt")], reqs
        data, obs = assert_envelope(res, expected_requests=1)
        assert data["module"]["dispatch_mode"] == "identity-filtered", data["module"]
        assert obs["classification"] == "robots_txt_found", obs
        assert len(obs["sample"]["disallow"]) == 5, obs["sample"]
        assert obs["omitted"]["disallow"] == 13, obs["omitted"]
        report.append(
            {
                "case": "positive_bounded_identity_filtered",
                "call_count": len(reqs),
                "paths": [p for _, p in reqs],
                "status": res["status"],
                "verdict": res["verdict"],
                "findings_count": len(res["output"].get("findings") or []),
                "outcome": data["assessment"]["outcome"],
                "classification": obs["classification"],
                "summary": data["assessment"]["summary"],
            }
        )

    # 2a. Empty body (0 bytes)
    with FixtureServer(200, [("Content-Type", "text/plain")], b"") as srv:
        res = run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(srv.port),
                "--protocol",
                "tcp",
                "--service",
                "http",
                "--state",
                "open",
            ]
        )
        reqs = srv.snapshot_requests()
        assert len(reqs) == 1 and reqs == [("GET", "/robots.txt")], reqs
        data, obs = assert_envelope(res, expected_requests=1)
        assert data["assessment"]["outcome"] == "not_matched", data["assessment"]
        assert obs["classification"] == "empty", obs
        assert obs["robots_txt_present"] is False, obs
        assert obs["body_bytes"] == 0, obs
        report.append(
            {
                "case": "empty_zero_bytes",
                "call_count": len(reqs),
                "paths": [p for _, p in reqs],
                "status": res["status"],
                "verdict": res["verdict"],
                "findings_count": len(res["output"].get("findings") or []),
                "outcome": data["assessment"]["outcome"],
                "classification": obs["classification"],
                "summary": data["assessment"]["summary"],
            }
        )

    # 2b. Empty directives (comments only)
    with FixtureServer(200, [("Content-Type", "text/plain")], COMMENTS_ONLY_BODY) as srv:
        res = run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(srv.port),
                "--protocol",
                "tcp",
                "--service",
                "http",
                "--state",
                "open",
            ]
        )
        reqs = srv.snapshot_requests()
        assert len(reqs) == 1 and reqs == [("GET", "/robots.txt")], reqs
        data, obs = assert_envelope(res, expected_requests=1)
        assert data["assessment"]["outcome"] == "not_matched", data["assessment"]
        assert obs["classification"] == "empty", obs
        assert obs["robots_txt_present"] is False, obs
        assert obs["counts"]["recognized_directives"] == 0, obs
        assert obs["counts"]["comment_lines"] == 2, obs
        report.append(
            {
                "case": "empty_comments_only",
                "call_count": len(reqs),
                "paths": [p for _, p in reqs],
                "status": res["status"],
                "verdict": res["verdict"],
                "findings_count": len(res["output"].get("findings") or []),
                "outcome": data["assessment"]["outcome"],
                "classification": obs["classification"],
                "summary": data["assessment"]["summary"],
            }
        )

    # 3a. Generic HTML with text/html Content-Type
    with FixtureServer(200, [("Content-Type", "text/html; charset=utf-8")], GENERIC_HTML_BODY) as srv:
        res = run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(srv.port),
                "--protocol",
                "tcp",
                "--service",
                "http",
                "--state",
                "open",
            ]
        )
        reqs = srv.snapshot_requests()
        assert len(reqs) == 1 and reqs == [("GET", "/robots.txt")], reqs
        data, obs = assert_envelope(res, expected_requests=1)
        assert data["assessment"]["outcome"] == "inconclusive", data["assessment"]
        assert obs["classification"] == "generic_html", obs
        assert obs["html_detected"] is True, obs
        assert obs["robots_txt_present"] is False, obs
        assert "fake-html-path" not in json.dumps(res), res
        report.append(
            {
                "case": "generic_html_content_type",
                "call_count": len(reqs),
                "paths": [p for _, p in reqs],
                "status": res["status"],
                "verdict": res["verdict"],
                "findings_count": len(res["output"].get("findings") or []),
                "outcome": data["assessment"]["outcome"],
                "classification": obs["classification"],
                "summary": data["assessment"]["summary"],
            }
        )

    # 3b. Generic HTML misconfigured as text/plain
    with FixtureServer(200, [("Content-Type", "text/plain")], GENERIC_HTML_BODY) as srv:
        res = run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(srv.port),
                "--protocol",
                "tcp",
                "--service",
                "http",
                "--state",
                "open",
            ]
        )
        reqs = srv.snapshot_requests()
        assert len(reqs) == 1 and reqs == [("GET", "/robots.txt")], reqs
        data, obs = assert_envelope(res, expected_requests=1)
        assert data["assessment"]["outcome"] == "inconclusive", data["assessment"]
        assert obs["classification"] == "generic_html", obs
        assert obs["html_detected"] is True, obs
        assert obs["robots_txt_present"] is False, obs
        assert "fake-html-path" not in json.dumps(res), res
        report.append(
            {
                "case": "generic_html_misconfigured_text_plain",
                "call_count": len(reqs),
                "paths": [p for _, p in reqs],
                "status": res["status"],
                "verdict": res["verdict"],
                "findings_count": len(res["output"].get("findings") or []),
                "outcome": data["assessment"]["outcome"],
                "classification": obs["classification"],
                "summary": data["assessment"]["summary"],
            }
        )

    # 4a. Ambiguous / Auth challenge (401 + WWW-Authenticate)
    with FixtureServer(
        401,
        [
            ("Content-Type", "text/plain"),
            ("WWW-Authenticate", 'Basic realm="secret-corp-realm", charset="UTF-8"'),
        ],
        b"Authentication required\n",
    ) as srv:
        res = run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(srv.port),
                "--protocol",
                "tcp",
                "--service",
                "http",
                "--state",
                "open",
            ]
        )
        reqs = srv.snapshot_requests()
        assert len(reqs) == 1 and reqs == [("GET", "/robots.txt")], reqs
        data, obs = assert_envelope(res, expected_requests=1)
        assert data["assessment"]["outcome"] == "inconclusive", data["assessment"]
        assert obs["classification"] == "auth_challenge", obs
        assert obs["ambiguous"] is True, obs
        assert obs["robots_txt_present"] is False, obs
        assert obs["auth_schemes"] == ["Basic"], obs
        assert "secret-corp-realm" not in json.dumps(res), res
        report.append(
            {
                "case": "auth_challenge_401",
                "call_count": len(reqs),
                "paths": [p for _, p in reqs],
                "status": res["status"],
                "verdict": res["verdict"],
                "findings_count": len(res["output"].get("findings") or []),
                "outcome": data["assessment"]["outcome"],
                "classification": obs["classification"],
                "summary": data["assessment"]["summary"],
            }
        )

    # 4b. Ambiguous / Access denied (403)
    with FixtureServer(
        403,
        [("Content-Type", "text/html")],
        b"<html><body>403 Forbidden - WAF Challenge</body></html>",
    ) as srv:
        res = run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(srv.port),
                "--protocol",
                "tcp",
                "--service",
                "http",
                "--state",
                "open",
            ]
        )
        reqs = srv.snapshot_requests()
        assert len(reqs) == 1 and reqs == [("GET", "/robots.txt")], reqs
        data, obs = assert_envelope(res, expected_requests=1)
        assert data["assessment"]["outcome"] == "inconclusive", data["assessment"]
        assert obs["classification"] == "access_denied", obs
        assert obs["ambiguous"] is True, obs
        assert obs["robots_txt_present"] is False, obs
        report.append(
            {
                "case": "ambiguous_access_denied_403",
                "call_count": len(reqs),
                "paths": [p for _, p in reqs],
                "status": res["status"],
                "verdict": res["verdict"],
                "findings_count": len(res["output"].get("findings") or []),
                "outcome": data["assessment"]["outcome"],
                "classification": obs["classification"],
                "summary": data["assessment"]["summary"],
            }
        )

    # 4c. Ambiguous / Redirect (302 to login; must NOT follow)
    with FixtureServer(
        302,
        [("Location", "/sso/login?state=secret_redirect_token")],
        b"",
    ) as srv:
        res = run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(srv.port),
                "--protocol",
                "tcp",
                "--service",
                "http",
                "--state",
                "open",
            ]
        )
        reqs = srv.snapshot_requests()
        assert len(reqs) == 1 and reqs == [("GET", "/robots.txt")], reqs
        data, obs = assert_envelope(res, expected_requests=1)
        assert data["assessment"]["outcome"] == "inconclusive", data["assessment"]
        assert obs["classification"] == "redirect", obs
        assert obs["ambiguous"] is True, obs
        assert obs["redirected"] is True, obs
        assert obs["location_present"] is True, obs
        assert "secret_redirect_token" not in json.dumps(res), res
        report.append(
            {
                "case": "ambiguous_redirect_302",
                "call_count": len(reqs),
                "paths": [p for _, p in reqs],
                "status": res["status"],
                "verdict": res["verdict"],
                "findings_count": len(res["output"].get("findings") or []),
                "outcome": data["assessment"]["outcome"],
                "classification": obs["classification"],
                "summary": data["assessment"]["summary"],
            }
        )

    # Unknown service on a nonstandard port remains eligible until the operator selects filtering.
    for service in ("", "unknown"):
        for mode, expected in (("permissive", 1), ("identity-filtered", 0)):
            with FixtureServer(200, [("Content-Type", "text/plain")], POSITIVE_ROBOTS_BODY) as srv:
                argv = ["--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--service", service]
                if mode == "identity-filtered":
                    argv += ["--args", json.dumps({"dispatch_mode": mode})]
                res = run_scribe(argv)
                reqs = srv.snapshot_requests()
                assert len(reqs) == expected and res["verdict"] == "unknown", res
                assert res["status"] == ("completed" if expected else "skipped"), res
                report.append({"case": f"nonstandard-{service}-{mode}", "call_count": len(reqs), "status": res["status"]})

    # 6. Skip / no-request cases (non-HTTP service, closed port, UDP, port 0, dispatch_mode=disabled)
    with FixtureServer(
        200, [("Content-Type", "text/plain")], POSITIVE_ROBOTS_BODY
    ) as srv:
        for label, extra in [
            (
                "skip_non_http_service_ssh",
                [
                    "--args", '{"dispatch_mode":"identity-filtered"}',
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(srv.port),
                    "--protocol",
                    "tcp",
                    "--service",
                    "ssh",
                    "--state",
                    "open",
                ],
            ),
            (
                "skip_closed_port",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(srv.port),
                    "--protocol",
                    "tcp",
                    "--service",
                    "http",
                    "--state",
                    "closed",
                ],
            ),
            (
                "skip_udp_protocol",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(srv.port),
                    "--protocol",
                    "udp",
                    "--service",
                    "http",
                    "--state",
                    "open",
                ],
            ),
            (
                "skip_host_only_port_zero",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--protocol",
                    "tcp",
                    "--service",
                    "http",
                ],
            ),
            (
                "skip_dispatch_disabled",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(srv.port),
                    "--protocol",
                    "tcp",
                    "--service",
                    "http",
                    "--state",
                    "open",
                    "--args",
                    json.dumps({"dispatch_mode": "disabled"}),
                ],
            ),
        ]:
            res = run_scribe(extra)
            reqs = srv.snapshot_requests()
            assert len(reqs) == 0, f"{label}: unexpected requests {reqs}"
            assert res["status"] == "skipped", res
            assert res["verdict"] == "unknown", res
            report.append(
                {
                    "case": label,
                    "call_count": len(reqs),
                    "paths": [p for _, p in reqs],
                    "status": res["status"],
                    "verdict": res["verdict"],
                    "skip_reason": res["output"].get("skip_reason"),
                }
            )

    return report


def main() -> int:
    results = run_all()
    print(json.dumps({"passed": len(results), "cases": results}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
