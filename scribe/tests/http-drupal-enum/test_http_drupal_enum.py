#!/usr/bin/env python3
"""Verify Drupal root-page observations and request boundaries on loopback."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

FIXTURES = Path(__file__).resolve().parent
REPO = FIXTURES.parents[2]
SCRIBE = REPO / "scribe"
MODULE = SCRIBE / "http-drupal-enum.lua"
WORDPRESS = SCRIBE / "http-wordpress-enum.lua"
CLI = Path(os.environ.get("SCRIBE_CLI", REPO.parent / "scribe-cli"))

sys.path.insert(0, str(FIXTURES.with_name("http-wordpress-enum")))
sys.path.insert(0, str(SCRIBE / "authoring"))
from compose import compose_source
from test_http_wordpress_enum import Listener, document

MODULE_ASSET = "/sites/all/modules/PRIVATE_MODULE/assets/example.js"
THEME_ASSET = "/sites/all/themes/PRIVATE_THEME/style.css"
REFERENCE = f'<script src="{MODULE_ASSET}"></script>'


class DrupalEnumTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = Listener()
        cls.secondary = Listener()
        cls.target_cases = 0

    @classmethod
    def tearDownClass(cls):
        print(f"{CLI}: {cls.target_cases} target invocations")
        for name, listener in (("origin", cls.origin), ("secondary", cls.secondary)):
            connections, requests = listener.totals()
            print(f"{CLI}: {name} observed {connections} TCP connections, {requests} HTTP requests")
            listener.close()

    def cli(self, *args, module=MODULE, rc=0):
        result = subprocess.run(
            [str(CLI), "--dialect", "sirius", "--script", str(module), *args],
            capture_output=True, text=True, cwd=REPO, timeout=15,
        )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, rc, output)
        for private in ("PRIVATE_", "/sites/all/", "/sites/default/", "83.24.91"):
            self.assertNotIn(private, output)
        records = [json.loads(line) for line in result.stdout.splitlines() if line]
        self.assertEqual(len(records), 1, output)
        return records[0]

    def target(self, html="", *, status=200, headers=None, module=MODULE, args=None,
               record_status="completed", **facts):
        type(self).target_cases += 1
        self.origin.set_response(html, status, headers)
        self.secondary.set_response("")
        target = {"host": "127.0.0.1", "port": self.origin.server_port, "protocol": "tcp", **facts}
        with tempfile.TemporaryDirectory() as tmp:
            facts_path = Path(tmp) / "facts.json"
            facts_path.write_text(json.dumps([target]), encoding="utf-8")
            cli = ["--facts", str(facts_path)]
            if args is not None:
                cli += ["--args", json.dumps(args)]
            record = self.cli(*cli, module=module, rc=int(record_status == "error"))
        if target["protocol"] == "udp":
            self.assertIn(record["status"], ("skipped", "excluded"))
        else:
            self.assertEqual(record["status"], record_status)

        connections, requests = self.origin.snapshot()
        expected = int(record_status == "completed")
        self.assertEqual(connections, expected)
        self.assertEqual(len(requests), expected)
        self.assertEqual(self.secondary.snapshot(), (0, []))
        if not expected:
            return record

        request_line, wire_headers = requests[0]
        self.assertEqual(request_line, "GET / HTTP/1.1")
        self.assertEqual(wire_headers["Host"], f"127.0.0.1:{self.origin.server_port}")
        self.assertLessEqual({name.lower() for name in wire_headers}, {"host", "user-agent", "connection"})
        self.assertEqual(record["verdict"], "unknown")
        self.assertEqual(record["output"].get("findings", []), [])
        data = record["output"]["data"]
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        return data

    def assert_counts(self, data, modules, themes, *, first="module_references"):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed" if modules or themes else "not_matched")
        counts = assessment["observations"]
        self.assertEqual(counts, {first: modules, "theme_references": themes})
        for count in counts.values():
            self.assertIs(type(count), int)

    def assert_inconclusive(self, data, reason):
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertNotIn("observations", data["assessment"])
        self.assertEqual(data["reason"]["code"], reason)

    def test_composition_check_and_list(self):
        spec = FIXTURES / "http-drupal-enum.spec.lua"
        expected = MODULE.read_bytes()
        self.assertEqual(compose_source(spec.read_text(encoding="utf-8")).encode("utf-8"), expected)
        with tempfile.TemporaryDirectory() as tmp:
            generated = Path(tmp) / MODULE.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring/compose.py"), "--spec", str(spec),
                 "--output", str(generated)],
                capture_output=True, check=True, cwd=tmp,
            )
            self.assertEqual(generated.read_bytes(), expected)
            self.assertEqual(self.cli("--check", module=generated)["status"], "checked")
            meta = self.cli("--list-modules", module=generated)
        self.assertEqual(meta["match"], {"protocols": ["tcp"]})
        self.assertEqual(meta["dialect"], "sirius")
        self.assertEqual(meta.get("warnings", []), [])

    def test_unrelated_registered_specs_keep_artifact_bytes(self):
        modules = json.loads((SCRIBE / "manifest.json").read_text(encoding="utf-8"))["modules"]
        checked = 0
        for module_id, entry in modules.items():
            if module_id in ("http-wordpress-enum", "http-drupal-enum"):
                continue
            spec = SCRIBE / "tests" / module_id / f"{module_id}.spec.lua"
            if spec.is_file():
                with self.subTest(module=module_id):
                    composed = compose_source(spec.read_text(encoding="utf-8")).encode("utf-8")
                    self.assertEqual(composed, (REPO / entry["path"]).read_bytes())
                    checked += 1
        self.assertGreater(checked, 0)
        print(f"Composer regression compared {checked} unrelated registered specs")

    def test_drupal_7_rendered_tags(self):
        # drupal_pre_render_scripts/styles rendered by theme_html_tag in Drupal 7.
        base = f"http://127.0.0.1:{self.secondary.server_port}/PRIVATE_SUBSITE"
        html = document(
            f'<script type="text/javascript" src="{base}{MODULE_ASSET}?v=83.24.91"></script>\n'
            f'<link type="text/css" rel="stylesheet" href="{base}{THEME_ASSET}?PRIVATE_CACHE" media="all" />\n'
        )
        self.assert_counts(self.target(html, headers=[
            ("Content-Type", "text/html; charset=UTF-8"), ("Set-Cookie", "sid=PRIVATE_COOKIE"),
        ]), 1, 1)
        self.assert_counts(self.target(html, module=WORDPRESS), 0, 0, first="plugin_references")

    def test_default_drupal_page(self):
        # Drupal 7.103 html.tpl.php and the inline wrapper in drupal_pre_render_scripts.
        declaration = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML+RDFa 1.0//EN"\n'
                       '  "http://www.w3.org/MarkUp/DTD/xhtml-rdfa-1.dtd">')
        inline = ('<script type="text/javascript">\n<!--//--><![CDATA[//><!--\n'
                  'jQuery.extend(Drupal.settings, {"path": "PRIVATE_INLINE"});\n'
                  '//--><!]]>\n</script>')
        html = (declaration + '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" dir="ltr">'
                + '<head profile="http://www.w3.org/1999/xhtml/vocab">' + inline + REFERENCE
                + f'<link rel="stylesheet" href="{THEME_ASSET}" /></head><body></body></html>')
        self.assert_counts(self.target(html), 1, 1)
        for broken in (html.replace("xhtml-rdfa-1.dtd", "different.dtd"),
                       html.replace("//--><!]]>", "//-->"),
                       html.replace("PRIVATE_INLINE", "<ScRiPt id=decoy>")):
            self.assert_inconclusive(self.target(broken), "unsupported_html")
        self.assert_inconclusive(self.target(html, module=WORDPRESS), "unsupported_html")

    def test_wordpress_cross_negative(self):
        html = document(
            '<script src="/wp-content/plugins/PRIVATE_PLUGIN/assets/app.js"></script>'
            '<link rel="stylesheet" href="/wp-content/themes/PRIVATE_THEME/style.css">'
        )
        self.assert_counts(self.target(html), 0, 0)

    def test_default_paths_case_and_first_attributes(self):
        default_module = MODULE_ASSET.replace("/sites/all/", "/sites/default/")
        default_theme = THEME_ASSET.replace("/sites/all/", "/sites/default/")
        secondary = f"127.0.0.1:{self.secondary.server_port}"
        html = document(
            f'<LINK REL="alternate\tStyleSheet" href=//{secondary}{default_module}>'
            f'<script type="module" SRC="HTTPS://{secondary}{default_theme}#PRIVATE_FRAGMENT" src="{MODULE_ASSET}"></script>'
            f'<script type="" type="application/json" src="{default_module.lstrip("/")}"></script>'
            f'<script src src="{MODULE_ASSET}"></script>'
            f'<link rel="preload" rel="stylesheet" href="{THEME_ASSET}">'
            f'<link rel="stylesheet" href="/empty.css" HREF="{THEME_ASSET}">'
            f'<script src="{default_module}/{MODULE_ASSET.lstrip("/")}{THEME_ASSET}"></script>'
            f'<script src="{MODULE_ASSET}"></script>'
        )
        self.assert_counts(self.target(html), 4, 2)

    def test_markup_decoys(self):
        fake_link = f"<link rel='stylesheet' href='{THEME_ASSET}'>"
        html = document(
            f"<!-- {REFERENCE}{fake_link} -->"
            f"<script>let path = '{MODULE_ASSET}';</script>"
            f"<div data-markup=\"{fake_link}\">{MODULE_ASSET}</div>"
            f"<template><template>{REFERENCE}</template>{fake_link}</template>"
            f"<textarea>{fake_link}</textarea><noscript>{fake_link}</noscript>"
            f"<style>@import url('{THEME_ASSET}');</style>"
            f'<a href="{MODULE_ASSET}">asset</a><img src="{MODULE_ASSET}">'
            f'<script data-src="{MODULE_ASSET}" src="/safe.js#{MODULE_ASSET}"></script>'
            f'<link rel="stylesheet" href="/safe.css?url={THEME_ASSET}">'
            f'<link rel="preload" href="{THEME_ASSET}">'
            f'<script type="application/json" src="{MODULE_ASSET}"></script>'
        )
        self.assert_counts(self.target(html), 0, 0)

    def test_path_decoys(self):
        paths = [
            "/modules/PRIVATE_MODULE/file.js",
            "/themes/PRIVATE_THEME/style.css",
            "/sites/custom.example/modules/PRIVATE_MODULE/file.js",
            "/sites/default/files/js/PRIVATE_AGGREGATE.js",
            "/sites/all/modules/PRIVATE_MODULE",
            "/sites/all/modules//file.js",
            "/sites/default/themes/PRIVATE_THEME/directory/",
            "/prefix-sites/all/modules/PRIVATE_MODULE/file.js",
            "/sites/all/modules-extra/PRIVATE_MODULE/file.js",
            "/sites/ALL/modules/PRIVATE_MODULE/file.js",
            MODULE_ASSET.replace("/modules/", "%2fmodules/"),
            MODULE_ASSET.replace("/modules/", "&#47;modules/"),
            MODULE_ASSET.replace("/", "\\"),
            f"/prefix/..{MODULE_ASSET}",
            f"https:{MODULE_ASSET}",
            f"ftp://localhost{MODULE_ASSET}",
            f"//PRIVATE_USER:PRIVATE_PASSWORD@localhost{MODULE_ASSET}",
        ]
        for path in paths:
            with self.subTest(path=path):
                self.assert_counts(self.target(document(f'<script src="{path}"></script>')), 0, 0)

    def test_incomplete_or_unsupported_html(self):
        cases = [
            (document(REFERENCE + " " * 16384), "incomplete_body"),
            (document(" " * 16384 + REFERENCE), "incomplete_body"),
            (REFERENCE + '<link rel="stylesheet" href="unfinished', "unsupported_html"),
            (REFERENCE + f'<script src="{MODULE_ASSET}">', "unsupported_html"),
            (REFERENCE + "<!-- unfinished", "unsupported_html"),
            (REFERENCE + "<template>", "unsupported_html"),
            (REFERENCE + "<select></select>", "unsupported_html"),
            (REFERENCE + "<svg></svg>", "unsupported_html"),
            (REFERENCE + "<script><!--<script></script>--></script>", "unsupported_html"),
            ("", "empty_body"),
        ]
        for index, (html, reason) in enumerate(cases):
            with self.subTest(case=index):
                self.assert_inconclusive(self.target(html), reason)

    def test_unusable_http(self):
        html = document(REFERENCE)
        location = f"http://127.0.0.1:{self.secondary.server_port}/PRIVATE_REDIRECT"
        for status, headers, reason in (
            (302, [("Location", location)], "redirect_not_followed"),
            (401, [("WWW-Authenticate", 'Basic realm="PRIVATE_REALM"')], "auth_required"),
            (407, [("Proxy-Authenticate", 'Basic realm="PRIVATE_REALM"')], "auth_required"),
            (404, [("Content-Type", "text/html")], "non_200_status"),
            (200, [("Content-Type", "application/json")], "unsupported_media_type"),
            (200, [("Content-Type", "text/html"), ("Content-Encoding", "br")], "unsupported_content_encoding"),
            (200, [("Content-Type", "text/html"), ("Content-Length", "16384")], "transport_error"),
        ):
            with self.subTest(status=status, reason=reason):
                self.assert_inconclusive(self.target(html, status=status, headers=headers), reason)

    def test_dispatch(self):
        html = document(REFERENCE)
        for facts in ({}, {"service": "unknown"}, {"service": "ssh", "product": "openssh", "confidence": 1}):
            with self.subTest(facts=facts):
                data = self.target(html, **facts)
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")
                self.assert_counts(data, 1, 0)

        strict = {"dispatch_mode": "identity-filtered"}
        self.assert_counts(self.target(html, args=strict, service="http-alt"), 1, 0)
        self.assert_counts(self.target(html, args=strict, service="https", product="drupal"), 1, 0)
        for facts in ({}, {"service": "unknown"}, {"service": "ssh"}, {"service": "http", "product": "wordpress"}):
            with self.subTest(strict=facts):
                self.target(html, args=strict, record_status="skipped", **facts)
        self.target(html, args={"dispatch_mode": "disabled"}, service="http", record_status="skipped")
        self.target(html, protocol="udp", record_status="excluded")

    def test_product_confidence_cutoff(self):
        html = document(REFERENCE)
        cutoff = {"skip_conflicting_product_at": 0.8}
        for product, confidence in (("wordpress", 0.79), ("drupal", 0.8), ("unknown", 1)):
            with self.subTest(product=product, confidence=confidence):
                data = self.target(html, args=cutoff, product=product, confidence=confidence)
                self.assert_counts(data, 1, 0)
                reports_confidence = "confidence" in data["identity"]["supplied"]
                if reports_confidence:
                    self.assertEqual(data["identity"]["supplied"]["confidence"], confidence)
        data = self.target(html, args=cutoff, product="wordpress", confidence=0.8,
                           record_status="skipped" if reports_confidence else "completed")
        if not reports_confidence:
            self.assert_counts(data, 1, 0)

    def test_argument_rejections(self):
        html = document(REFERENCE)
        for key, value in {
            "root": "/PRIVATE_ROOT", "number": "all", "modules_path": "/PRIVATE_PATH",
            "themes_path": "/PRIVATE_PATH", "type": "themes", "http-drupal-enum.root": "/PRIVATE_ROOT",
            "http-drupal-enum.number": 100, "http-drupal-enum.modules_path": "/PRIVATE_PATH",
            "http-drupal-enum.themes_path": "/PRIVATE_PATH", "http-drupal-enum.type": "modules",
            "headers": {"Authorization": "Bearer PRIVATE_TOKEN"}, "cookie": "PRIVATE_COOKIE",
            "path": "/PRIVATE_PATH", "method": "HEAD", "follow_redirects": True, "candidates": ["PRIVATE_MODULE"],
            "dispatch_mode": "PRIVATE_MODE", "skip_conflicting_product_at": 0,
        }.items():
            with self.subTest(argument=key):
                self.target(html, args={key: value}, record_status="error")


if __name__ == "__main__":
    unittest.main(verbosity=2)
