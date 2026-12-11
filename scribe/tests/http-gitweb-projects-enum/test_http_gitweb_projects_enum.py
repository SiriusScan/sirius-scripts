#!/usr/bin/env python3
"""Exercise the native Gitweb inventory with a real CLI and ephemeral loopback."""
import json
import os
from pathlib import Path
from select import select
from socketserver import StreamRequestHandler, TCPServer
import subprocess
from threading import Thread
import unittest


SCRIBE = Path(__file__).resolve().parents[2]
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
MODULE = SCRIBE / "http-gitweb-projects-enum.lua"
GENERATOR = "<META CONTENT='GitWeb/fixture-secret-version git/fixture-secret-git' NAME=generator>"
HEADER = "<tr><th>Project</th><th>Description</th><th>Owner</th><th></th></tr>"
wire_requests = []


def row(href="?p=fixture-secret-project.git;a=summary", *, forks="", owner=True,
        description_href=None, action_href="/fixture-secret-project.git/log"):
    description_href = href if description_href is None else description_href
    return (
        f'<tr class="dark">{forks}<td><a href="{href}" class=list>'
        f'<span>fixture-secret-project</span></a></td>'
        f'<td><a title="fixture-secret-long-description" class=list href="{description_href}">'
        f'fixture-secret-description</a></td>'
        + ('<td><i><span title="fixture-secret-owner">fixture-secret-owner-short</span></i></td>' if owner else '')
        + f'<td class=link><a href="{action_href}">log</a></td></tr>'
    )


def table(rows="", header=HEADER):
    return f'<TABLE class="listing project_list">{header}{rows}</TABLE>'


def page(body, generator=GENERATOR):
    return f'<!DOCTYPE html><html><head>{generator}</head><body>{body}</body></html>'


class FixtureHandler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = [self.rfile.readline(4096)]
        while True:
            line = self.rfile.readline(4096)
            if line in (b"", b"\r\n"):
                break
            request.append(line)
        self.server.requests.append(request)
        self.wfile.write(self.server.response)


class GitwebInventoryTest(unittest.TestCase):
    def fixture(self, body, *, status=200, content_type="text/html; charset=utf-8",
                mode_args=None, service="", protocol="tcp", expected="completed",
                count=None, complete=False, reason=None, product=None):
        payload = body.encode()
        media_header = f"Content-Type: {content_type}\r\n" if content_type else ""
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as server:
            server.requests = []
            server.response = (
                f"HTTP/1.1 {status} fixture-secret-reason\r\n"
                f"Content-Length: {len(payload)}\r\n{media_header}"
                "Connection: close\r\n"
                "Location: /fixture-secret-redirect\r\n"
                "Set-Cookie: session=fixture-secret-cookie\r\n"
                'WWW-Authenticate: Basic realm="fixture-secret-realm"\r\n\r\n'
            ).encode() + payload
            host, port = server.server_address
            self.assertGreater(port, 1024)
            self.assertNotIn(port, {3000, 8000, 8008, 8080, 8081, 8180, 8443, 8888, 9080, 9090})
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            args = [
                CLI, "--dialect", "sirius", "--script", str(MODULE), "--host", host,
                "--port", str(port), "--protocol", protocol, "--service", service,
                "--state", "open", "--args", json.dumps(mode_args or {}), "--timeout", "2s",
            ]
            if product is not None:
                args.extend(["--product", product])
            try:
                proc = subprocess.run(args, capture_output=True, text=True, timeout=10)
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(select([server.socket], [], [], 0)[0], [], "unhandled fixture connection")

        wire_requests.append(len(server.requests))
        self.assertEqual(proc.returncode, int(expected == "error"), proc.stdout + proc.stderr)
        self.assertNotIn("fixture-secret-", proc.stdout + proc.stderr)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record.get("output", {})
        self.assertFalse(output.get("findings"))

        if expected != "completed":
            self.assertEqual(server.requests, [])
            if reason:
                self.assertIn(f"code={reason} ", output["logs"])
            return

        request, = server.requests
        self.assertEqual(request[0], b"GET / HTTP/1.1\r\n")
        names = {line.partition(b":")[0].lower() for line in request[1:]}
        self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"}, names)
        data = output["data"]
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["identity"]["observed"]["service"], "http")
        for field in ("product", "version"):
            self.assertNotIn(field, data["identity"]["observed"])
        if not service:
            self.assertNotIn("service", data["identity"]["supplied"])
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "observed" if count is not None else "inconclusive", data)
        observations = {
            "http_status": status, "project_list_observed": count is not None, "count_complete": complete,
        }
        if count is not None:
            observations["project_count"] = count
        self.assertEqual(assessment["observations"], observations)
        self.assertEqual(assessment["confidence"], "high" if complete else ("medium" if count is not None else "none"))
        self.assertEqual(data["reason"]["code"], reason)

    def test_project_rows(self):
        legacy = row("gitweb.cgi?p=fixture-secret-old.git&amp;a=summary")
        forks = '<td><a href="?p=fixture-secret-parent.git;a=forks">+</a></td>'
        path_info = row("/gitweb/fixture-secret-path.git", forks=forks, owner=False,
                        action_href="/gitweb/fixture-secret-path.git/shortlog")
        default_summary = row("?p=fixture-secret-default.git")
        rows = f"<tbody>{legacy}{path_info}{default_summary}</tbody>"
        self.fixture(page(table(rows, header=f"<thead>{HEADER}</thead>")), count=3, complete=True,
                     reason="project_list_observed")
        self.fixture(page(table(row())), count=1, complete=True, reason="project_list_observed",
                     service="http-alt", mode_args={"dispatch_mode": "identity-filtered"})

    def test_gitweb_xhtml_doctype(self):
        # Gitweb 2.55 emits an internal subset ahead of its generator declaration.
        prolog = ('<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE html [\n'
                  '<!ENTITY nbsp "&#xA0;">\n<!ENTITY sdot "&#x22C5;">\n]>')
        self.fixture(page(table(row())).replace("<!DOCTYPE html>", prolog),
                     count=1, complete=True, reason="project_list_observed")

    def test_empty_and_decoy_rows(self):
        nav_href = "?p=fixture-secret-nav.git;a=shortlog"
        mismatched = row(description_href="?p=fixture-secret-different.git;a=summary")
        nav = row(nav_href)
        false_path = row("/fixture-secret-navigation", action_href="/somewhere-else/log")
        header_link = '<tr><th><a class=list href="?p=fixture-secret-header.git">Sort</a></th></tr>'
        colspan = row().replace("<td>", "<td colspan=2>", 1)
        single_cell = '<tr><td><a class=list href="?p=fixture-secret-nav.git;a=summary">next</a></td></tr>'
        category = '<tr><td class=category colspan=5>fixture-secret-category</td></tr>'
        self.fixture(page(table(nav + mismatched + false_path + header_link + colspan + single_cell + category)),
                     reason="unrecognized_project_rows")
        self.fixture(page(table("", header="")), count=0, complete=True, reason="project_list_empty")

    def test_controls_and_lookalikes(self):
        project_table = table(row())
        inert_head = (
            f'<!-- {GENERATOR} --> <TITLE>{GENERATOR}</TITLE>'
            f'<style>{GENERATOR}</style><script><!--<script></script>{GENERATOR}</script>'
            f'<template>{GENERATOR}</template><meta data-fixture="{GENERATOR.replace(chr(39), "&apos;")}">'
        )
        for body in (
            page(project_table, ""), page(project_table, '<meta name=generator content=gitwebclone>'),
            page(project_table, '<meta name=generator content=gitweb_clone>'),
            page(project_table, '<meta name=generator content=gitweb-clone>'),
            page(project_table, '<meta name=generator content=gitweb.example>'),
            page(project_table, inert_head), page(GENERATOR + project_table, ""),
            page(project_table, f"<div></div>{GENERATOR}"),
            page(project_table, f"</br>{GENERATOR}"),
            page("<form>Fixture soft 404 / sign in</form>"),
            page(table(row()).replace("project_list", "project_list_extra")),
            page(f"<!-- {project_table} --><textarea>{project_table}</textarea>"),
            page(f"<template>{project_table}</template><noscript>{project_table}</noscript>"),
            page(f'<svg data-fixture=x/>{project_table}</svg>'),
            page(f"<span data-fixture='{project_table.replace(chr(39), '&apos;')}'></span>"),
        ):
            with self.subTest(body=body[:70]):
                self.fixture(body, reason="missing_project_list_evidence")
        inert_rows = (
            f"<!-- {row()} --><script>{row()}</script><template>{row()}</template>"
            f"<textarea>{row()}</textarea><span data-fixture='{row()}'></span>"
        )
        self.fixture(page(table(inert_rows + row())), count=1, complete=True, reason="project_list_observed")
        self.fixture("\ufeff" + page("<svg/>" + project_table), count=1, complete=True,
                     reason="project_list_observed")
        self.fixture(page(project_table + project_table), reason="ambiguous_project_list")
        self.fixture(page(project_table, GENERATOR + "<meta name=generator content=other>"),
                     reason="ambiguous_project_list")

    def test_http_controls(self):
        body = page(table(row()))
        for status, reason in ((401, "access_denied"), (404, "non_200_status"), (302, "redirect_not_followed")):
            with self.subTest(status=status):
                self.fixture(body, status=status, reason=reason)
        for media in (None, "text/plain", "application/xhtml+xml", "text/html, text/plain"):
            with self.subTest(media=media):
                self.fixture(body, content_type=media, reason="non_html_response")

    def test_truncation(self):
        opening = page("").split("</body>")[0] + '<table class="project_list">' + HEADER
        first = row()
        second = row("?p=fixture-secret-truncated.git;a=summary")
        partial = second.replace("</tr>", (" " * 16384) + "</tr>")
        self.fixture(opening + first + partial + "</table></body></html>", count=1,
                     reason="project_count_lower_bound")
        self.fixture(opening + partial + "</table></body></html>", reason="response_truncated")
        self.fixture(page(table(first)) + " " * 16384, count=1, reason="project_count_lower_bound")
        self.fixture(page(table()) + " " * 16384, reason="response_truncated")
        self.fixture(opening + first + second.removesuffix("</tr>"), reason="incomplete_markup")
        self.fixture(page(table(first + "<tr><td>unclosed" + second)), reason="incomplete_markup")
        self.fixture(page(("<br>" * 3900) + table(first)), count=1, complete=True, reason="project_list_observed")
        self.fixture(page(("<!-- filler -->" * 950) + table(first)), count=1, complete=True,
                     reason="project_list_observed")

    def test_dispatch_and_invalid_arguments(self):
        body = page(table(row()))
        strict = {"dispatch_mode": "identity-filtered"}
        for args, service, reason in (
            ({"dispatch_mode": "disabled"}, "http", "dispatch_disabled"),
            (strict, "", "identity_missing"),
            (strict, "ssh", "identity_mismatch"),
        ):
            self.fixture(body, mode_args=args, service=service, expected="skipped", reason=reason)
        self.fixture(body, protocol="udp", expected="skipped")
        self.fixture(body, mode_args=strict, service="http", product="nginx",
                     expected="skipped", reason="identity_mismatch")
        self.fixture(body, mode_args={"skip_conflicting_product_at": 0.9}, service="ssh",
                     product="nginx", count=1, complete=True, reason="project_list_observed")
        for args in (
            {"path": "/fixture-secret-path"}, {"http-gitweb-projects-enum.path": "/"},
            {"headers": {"X-Test": "fixture-secret-header"}}, {"credentials": "fixture-secret-credential"},
            {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": 0},
        ):
            self.fixture(body, mode_args=args, expected="error")


if __name__ == "__main__":
    try:
        unittest.main()
    finally:
        print(f"Wire requests: {sum(wire_requests)} across {len(wire_requests)} cases "
              f"({wire_requests.count(0)} cases sent zero).")
