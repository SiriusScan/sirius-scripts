#!/usr/bin/env python3
"""Verify the generated MongoDB status observer against loopback HTTP fixtures."""

from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import StreamRequestHandler, TCPServer
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SPEC = HERE / "mongodb-info.spec.lua"
MODULE = SCRIBE / "mongodb-info.lua"
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
EXPECT_CONFIDENCE = os.environ.get("SCRIBE_EXPECT_CONFIDENCE")
INSPECTION_BYTES = 16384
MEDIA = "text/html;charset=utf-8"
COUNTS = []
STYLE = (
    '<style type="text/css" media="screen">'
    "body { font-family: helvetica, arial, san-serif }\n"
    "table { border-collapse:collapse; border-color:#999; margin-top:.5em }\n"
    "th { background-color:#bbb; color:#000 }\n"
    "td,th { padding:.25em }\n"
    "</style>\n"
)
NAVIGATION = (
    '<p><a href="/_commands">List all commands</a> | \n'
    '<a href="/_replSet">Replica set status</a></p>\n'
)
COMMANDS_INTRO = (
    '<a title="These read-only context-less commands can be executed from the web interface. '
    'Results are json format, unless ?text=1 is appended in which case the result is output as text '
    'for easier human viewing">Commands</a>: '
)
COMMON_COMMANDS = {
    "buildInfo": "get version #, etc.\n{ buildinfo:1 }",
    "features": "return build level feature settings",
    "hostInfo": "returns information about the daemon's host",
    "serverStatus": "returns lots of administrative server statistics",
}
MONGOD_COMMANDS = {
    **COMMON_COMMANDS,
    "cursorInfo": " example: { cursorInfo : 1 }, deprecated",
    "isMaster": (
        "Check if this server is primary for a replica pair/set; also if it is --master or --slave "
        "in simple master/slave setups.\n{ isMaster : 1 }"
    ),
    "listDatabases": "list databases on this server",
    "replSetGetStatus": (
        "Report status of a replica set from the POV of this server\n{ replSetGetStatus : 1 }"
        "\nhttp://dochub.mongodb.org/core/replicasetcommands"
    ),
    "top": "usage by collection, in micros ",
}
MONGOS_COMMANDS = {
    **COMMON_COMMANDS,
    "cursorInfo": " example: { cursorInfo : 1 }",
    "listDatabases": "list databases on cluster",
}
CLOSE = "</body></html>\n"
PLUGIN = "<hr>\n<b>Log</b> <br>\n"
BUILD_ID = "f93542b0082ab6eea14b34b0d74c8c2e95cc57fe"
UPTIME = "87654321"


def pre(version="2.6.12", *, openssl="", git=BUILD_ID, system="fixture-private-system"):
    return (
        f"<pre>db version v{version}\ngit hash: {git}\n"
        f"{openssl}sys info: {system}\nuptime: {UPTIME} seconds\n</pre>"
    )


def page(*, binary="mongod", host="fixture-private-host:27271", version="2.6.12", commands=True,
         tail=PLUGIN + "<pre>fixture-private-log 9.9.9</pre>" + CLOSE, **build):
    name = f"{binary} {host}"
    strip = ""
    if commands:
        entries = MONGOD_COMMANDS if binary == "mongod" else MONGOS_COMMANDS
        strip = COMMANDS_INTRO + "".join(
            f'<a href="/{key}?text=1" title="{value}">{key}</a> '
            for key, value in sorted(entries.items())
        ) + "\n"
    return (
        f"<html><head>\n<title>{name}</title>\n{STYLE}</head>\n<body>\n<h2>{name}</h2>\n"
        f"{NAVIGATION}{strip}\n{pre(version, **build)}{tail}"
    )


class FixtureHandler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        lines = []
        self.server.connections.append(lines)
        while (line := self.rfile.readline(4096)) not in (b"", b"\r\n"):
            lines.append(line)
        self.wfile.write(self.server.response)


@contextmanager
def loopback_listeners():
    # TCP and UDP allocate ephemeral ports independently.
    for _ in range(16):
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as server, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            try:
                udp.bind(server.server_address)
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                continue
            yield server, udp
            return
    raise RuntimeError("Could not bind a loopback TCP and UDP listener on the same port")


class MongoDBStatusTest(unittest.TestCase):
    def fixture(self, body, *, version=None, reason="missing_status_evidence", status=200,
                media=MEDIA, framing="length", args=None, expected="completed", tls=False, **facts):
        payload = body.encode()
        types = (media,) if isinstance(media, str) else media or ()
        headers = "".join(f"Content-Type: {value}\r\n" for value in types)
        if framing == "chunked":
            headers += "Transfer-Encoding: chunked\r\n"
            payload = f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n"
        elif framing != "eof":
            headers += f"Content-Length: {len(payload) + (16 if framing == 'short' else 0)}\r\n"
        if 300 <= status < 400:
            headers += "Location: /fixture-private-redirect\r\n"
        if status in (401, 403):
            headers += 'WWW-Authenticate: Basic realm="fixture-private-realm"\r\n'

        with loopback_listeners() as (server, udp), tempfile.TemporaryDirectory() as directory:
            host, port = server.server_address
            self.assertGreater(port, 1024)
            env = None
            if tls:
                config = Path(directory) / "openssl.cnf"
                cert = Path(directory) / "cert.pem"
                key = Path(directory) / "key.pem"
                config.write_text(
                    "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
                    "[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=CA:TRUE\n",
                    encoding="ascii",
                )
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                     "-config", str(config), "-keyout", str(key), "-out", str(cert)],
                    check=True, capture_output=True, timeout=10,
                )
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(cert, key)
                server.socket = context.wrap_socket(server.socket, server_side=True)
                env = os.environ | {"SSL_CERT_FILE": str(cert), "SSL_CERT_DIR": directory,
                                    "GODEBUG": "x509sslcertoverrideplatform=1"}
            server.connections = []
            server.response = (
                f"HTTP/1.0 {status} fixture-private-status\r\n{headers}"
                "Set-Cookie: fixture-private-cookie=1\r\nConnection: close\r\n\r\n"
            ).encode() + payload
            if framing == "chunked":
                server.response = server.response.replace(b"HTTP/1.0 ", b"HTTP/1.1 ", 1)
            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", "tls": tls, **facts}
            facts_path = Path(directory) / "facts.json"
            facts_path.write_text(json.dumps([endpoint]), encoding="utf-8")
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(MODULE), "--facts", str(facts_path),
                     "--args", json.dumps(args or {}), "--timeout", "2s"],
                    capture_output=True, text=True, timeout=10, env=env,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket, udp], [], [], 0)[0], "unexpected TCP or UDP traffic")

        COUNTS.append(len(server.connections))
        transcript = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), transcript)
        for sentinel in ("fixture-private-", BUILD_ID, UPTIME, "27271", "9.9.9", "/_commands",
                         "/_replSet", "buildInfo?text=1"):
            self.assertNotIn(sentinel, transcript)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record.get("output") or {}
        self.assertFalse(output.get("findings"))
        if expected != "completed":
            self.assertEqual(server.connections, [])
            if expected == "skipped" and reason:
                self.assertIn(f"code={reason} ", output["logs"])
            return record

        lines, = server.connections
        self.assertEqual(lines[0], b"GET / HTTP/1.1\r\n")
        self.assertIn(f"Host: {host}:{port}\r\n".encode(), lines)
        names = {line.partition(b":")[0].lower() for line in lines[1:]}
        self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"}, lines)
        data = output["data"]
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["reason"]["code"], reason)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "observed" if version else
                         ("unavailable" if reason == "transport_error" else "inconclusive"))
        self.assertEqual(assessment["confidence"], "high" if version else "none")
        self.assertFalse(assessment.get("observations"))
        identity = data["identity"]["observed"]
        # The two standalone CLIs omit negotiated TLS parameters.
        service = "http"
        if reason == "transport_error":
            self.assertEqual(identity, {"confidence": "none"})
        elif version:
            self.assertEqual(identity, {
                "confidence": "high", "service": service, "product": "MongoDB", "version": version,
                "signals": ["http_response", "legacy_mongodb_status_header"],
            })
        else:
            self.assertEqual(identity, {
                "confidence": "high", "service": service, "signals": ["http_response"],
            })
        return data

    def positive(self, body, version="2.6.12", **kwargs):
        return self.fixture(body, version=version, reason="legacy_version_observed", **kwargs)

    def test_upstream_layouts_and_framing(self):
        self.positive(page())
        self.positive(page(binary="mongos", openssl="OpenSSL version: fixture-private-ssl\n"))
        self.positive(page(commands=False, git="not-scons", system="", tail=CLOSE), framing="eof")
        self.positive(page(version="3.0.15").replace("\n", "\r\n"), "3.0.15",
                      media='Text/HTML; Charset="UTF-8"', framing="chunked")
        no_help = page().replace(' title="returns lots of administrative server statistics"', "")
        self.positive(no_help, media="text/html")

    @unittest.skipUnless(os.environ.get("SCRIBE_TEST_TLS") == "1", "enable on hosts with per-process CA trust")
    def test_https_status_page(self):
        self.positive(page(), tls=True, service="http")

    def test_http_status_and_media(self):
        for status, reason in ((301, "redirect"), (307, "redirect"), (401, "access_denied"),
                               (403, "access_denied"), (404, "non_200_status"), (206, "non_200_status")):
            with self.subTest(status=status):
                self.fixture(page(), status=status, reason=reason)
        for media in (None, "text/plain", "application/json", "text/html, text/html", (MEDIA, MEDIA),
                      "text/html;charset=utf-16", "text/html;charset=utf-8;charset=utf-8",
                      "text/html;" + " " * 512 + "charset=utf-8"):
            with self.subTest(media=media):
                self.fixture(page(), media=media, reason="unexpected_media_type")
        self.fixture(page(), framing="short", reason="transport_error")

    def test_lookalikes_and_conflicting_markers(self):
        canonical = page()
        for body in (
            '{"version":"2.6.12","ok":1}',
            "<html><body>It looks like you are trying to access MongoDB over HTTP.</body></html>",
            "<html><head><title>Not found</title></head><body>" + NAVIGATION + pre() + CLOSE,
            "<html><head><title>Sign in</title></head><body><form>" + NAVIGATION + pre() + "</form>" + CLOSE,
            canonical.replace("<h2>mongod ", "<h2>mongos "),
            canonical.replace("<h2>mongod fixture-private-host:27271", "<h2>mongod fixture-private-other"),
            canonical.replace('href="/_commands"', 'href="/_commands?fixture-private-query"'),
            canonical.replace('href="/_replSet"', 'href="/_replset"'),
            canonical.replace("Replica set status", "Replica status"),
            canonical.replace(" | \n", " | <span></span>\n"),
            canonical.replace(NAVIGATION, "<!--" + NAVIGATION + "-->"),
            canonical.replace(NAVIGATION, "<script>" + NAVIGATION + "</script>"),
            canonical.replace(NAVIGATION, "<template>" + NAVIGATION + "</template>"),
            canonical.replace("buildInfo</a>", "features</a>"),
            canonical.replace(pre(), "<!--" + pre() + "-->"),
            canonical.replace(pre(), "<script>" + pre() + "</script>"),
            canonical.replace(pre(), "<template>" + pre() + "</template>"),
            canonical.replace(pre(), "<textarea>" + pre() + "</textarea>"),
            canonical.replace(pre(), PLUGIN + pre()),
            canonical.replace(pre(), pre() + pre("9.9.9")),
            canonical.replace(pre(), pre().replace("git hash: ", "db version v9.9.9\ngit hash: ")),
            "<!--" + canonical + "-->", "<script>" + canonical + "</script>",
            "<template>" + canonical + "</template>",
        ):
            with self.subTest(body=body[:100]):
                self.fixture(body)
        self.positive(canonical.replace("fixture-private-log 9.9.9", "fixture-private-log " + pre("9.9.9")))

    def test_version_block_and_prefix_limit(self):
        for version in ("2.6", "2.6.12-rc1", "2.6.12-pre-", "2.6.12.1", "2.6.12+build",
                        "2.6.12 anything", "2.6.１２", "2.6." + "1" * 64):
            with self.subTest(version=version):
                self.fixture(page(version=version))
        for body in (
            page().replace("git hash:", "git version:"),
            page().replace("sys info:", "system:"),
            page().replace(f"uptime: {UPTIME} seconds", "uptime: unavailable"),
            page().replace(" seconds\n</pre>", " seconds</pre>"),
            page().replace("</pre><hr>", "<hr>", 1),
            page().split("uptime:")[0],
        ):
            self.fixture(body)

        prefix, tail = page().split(PLUGIN, 1)
        for last_byte in (INSPECTION_BYTES - 1, INSPECTION_BYTES, INSPECTION_BYTES + 1):
            padding = "x" * (last_byte - len(prefix))
            body = prefix.replace("fixture-private-system", "fixture-private-system" + padding) + PLUGIN + tail
            self.assertEqual(body.index(PLUGIN), last_byte)
            if last_byte <= INSPECTION_BYTES:
                self.positive(body)
            else:
                self.fixture(body)
        self.positive(page(tail=PLUGIN + "<pre>" + "x" * 70000 + "</pre>" + CLOSE))
        self.fixture(page(tail=PLUGIN + "<pre>" + "x" * (1 << 20)), reason="transport_error")
        self.fixture(page().replace(NAVIGATION, " " * INSPECTION_BYTES + NAVIGATION))

    def test_dispatch_and_invalid_arguments(self):
        strict = {"dispatch_mode": "identity-filtered"}
        self.positive(page(), args=strict, service="http-alt")
        self.positive(page(), args=strict, product="MongoDB")
        self.positive(page(), service="ssh", product="unrelated")
        for args, facts, reason in (
            ({"dispatch_mode": "disabled"}, {}, "dispatch_disabled"),
            (strict, {}, "identity_missing"),
            (strict, {"service": "ssh"}, "identity_mismatch"),
            (strict, {"service": "http", "product": "nginx"}, "identity_mismatch"),
            ({}, {"protocol": "udp"}, None),
            ({}, {"state": "closed"}, "endpoint_closed"),
        ):
            self.fixture(page(), args=args, expected="skipped", reason=reason, **facts)
        for args in (
            {"path": "/fixture-private-path"}, {"db": "admin"}, {"port": 28017},
            {"headers": {"Cookie": "fixture-private-credential"}},
            {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": 0},
            {"skip_conflicting_product_at": "0.9"},
            {"dispatch_mode": "disabled", "skip_conflicting_product_at": 2},
        ):
            record = self.fixture(page(), args=args, expected="error")
            self.assertRegex(record["error"], "Unsupported argument|unsupported dispatch_mode|skip_conflicting_product_at")

    def test_product_confidence_cutoff(self):
        args = {"skip_conflicting_product_at": 0.9}
        facts = {"service": "http", "product": "nginx"}
        weak = self.positive(page(), args=args, confidence=0.89, **facts)
        has_confidence = "confidence" in weak["identity"]["supplied"]
        if EXPECT_CONFIDENCE is not None:
            self.assertEqual(has_confidence, EXPECT_CONFIDENCE == "1")
        if has_confidence:
            self.fixture(page(), args=args, confidence=0.9, expected="skipped",
                         reason="conflicting_product", **facts)
        else:
            self.positive(page(), args=args, confidence=0.9, **facts)
        self.positive(page(), args=args, confidence=1, product="mongos")

    def test_generated_parity_and_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            composed = Path(directory) / MODULE.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring" / "compose.py"), "--spec", str(SPEC),
                 "--output", str(composed), "--check-with", CLI],
                check=True, capture_output=True, timeout=10,
            )
            self.assertEqual(composed.read_bytes(), MODULE.read_bytes())
        listing = subprocess.run(
            [CLI, "--list-modules", "--dialect", "sirius", "--script", str(MODULE)],
            check=True, capture_output=True, timeout=10,
        )
        item, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(item["match"], {"protocols": ["tcp"]})
        self.assertEqual(item["warnings"], [])


if __name__ == "__main__":
    try:
        unittest.main()
    finally:
        print(f"Wire connections: {sum(COUNTS)} across {len(COUNTS)} loopback cases "
              f"({COUNTS.count(0)} with zero connections).")
