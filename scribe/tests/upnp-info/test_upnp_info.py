#!/usr/bin/env python3
"""Verify the native UPnP document inventory with the CLI and loopback fixtures."""
from contextlib import contextmanager
from errno import EADDRINUSE
import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import StreamRequestHandler, TCPServer
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
MODULE = SCRIBE / "upnp-info.lua"
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
NS = b"urn:schemas-upnp-org:device-1-0"
TYPE = b"urn:schemas-fixture-private:device:FixturePrivateDevice:2"
OPEN = b'<root xmlns="' + NS + b'">'
VERSION = b"<specVersion><major>2</major><minor>0</minor></specVersion>"
DEVICE_TYPE = b"<deviceType>" + TYPE + b"</deviceType>"
DEVICE = b"<device>" + DEVICE_TYPE + b"</device>"
VALID = OPEN + VERSION + DEVICE + b"</root>"


def response(body=VALID, *, status=200, media=b'text/xml; charset="utf-8"', extra=b"", length=None):
    size = len(body) if length is None else length
    content_type = b"Content-Type: " + media + b"\r\n" if media is not None else b""
    return (
        f"HTTP/1.1 {status} fixture-private-status\r\nContent-Length: {size}\r\n".encode()
        + content_type
        + b"Server: fixture-private-server MiniUPnPd/2.3.9\r\n"
        + b"Set-Cookie: fixture-private-session=abc\r\nConnection: close\r\n"
        + extra + b"\r\n" + body
    )


class FixtureHandler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = [self.rfile.readline(4096)]
        while line := self.rfile.readline(4096):
            if line == b"\r\n":
                break
            request.append(line)
        self.server.requests.append(request)
        self.wfile.write(self.server.response)


@contextmanager
def loopback():
    # TCP and UDP allocate ports independently. Retry if only one is available.
    for _ in range(10):
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as server, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM
        ) as udp:
            try:
                udp.bind(server.server_address)
            except OSError as error:
                if error.errno != EADDRINUSE:
                    raise
                continue
            yield server, udp
            return
    raise RuntimeError("could not bind the same ephemeral loopback port for TCP and UDP")


class UpnpInfoTest(unittest.TestCase):
    def fixture(self, http_response, *, expected="completed", args=None, plan=None, **facts):
        with loopback() as (server, udp):
            host, port = server.server_address
            self.assertGreater(port, 1024)
            server.requests = []
            server.response = http_response
            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", **facts}
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                with tempfile.TemporaryDirectory() as directory:
                    facts_file = Path(directory) / "facts.json"
                    facts_file.write_text(json.dumps([endpoint]), encoding="utf-8")
                    proc = subprocess.run(
                        [CLI, "--dialect", "sirius", "--script", str(MODULE), "--facts", str(facts_file),
                         "--args", json.dumps(args or {}), "--timeout", "2s"] + (["--plan"] if plan else []),
                        capture_output=True, text=True, timeout=10,
                    )
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket, udp], [], [], 0)[0], "unexpected network traffic")

        output_text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), output_text)
        for sentinel in (
            "fixture-private", "FixturePrivateDevice", "MiniUPnP", "2.3.9", "Darwin router", "12345678",
            "InternetGatewayDevice", "WANDevice", "WANConnectionDevice", "schemas-upnp-org",
            "developer.apple.com", "/WANIPCn.xml", "<device", "/rootDesc.xml",
        ):
            self.assertNotIn(sentinel, output_text)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        output = record.get("output") or {}
        self.assertFalse(record.get("findings"))
        self.assertFalse(output.get("findings"))
        data = output.get("data") or {}
        if expected != "completed":
            self.assertEqual(server.requests, [])
            if data:
                self.assertEqual(data["io"]["requests_attempted"], 0)
            if plan:
                self.assertIn(plan, output["skip_reason"])
            return data

        request, = server.requests
        self.assertEqual(request[0], b"GET /rootDesc.xml HTTP/1.1\r\n")
        fields = {key.lower(): value.strip() for key, _, value in
                  (line.partition(b":") for line in request[1:])}
        self.assertEqual(fields[b"host"], f"{endpoint['host']}:{port}".encode())
        self.assertLessEqual(fields.keys(), {b"host", b"user-agent", b"accept-encoding", b"connection"})
        self.assertEqual(len(fields), len(request) - 1)
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_attempted"], 1)
        return data

    def assert_description(self, data, numbers=None, reason="observed", outcome=None):
        self.assertEqual(data["reason"]["code"], reason, data)
        observed = data["identity"]["observed"]
        if reason == "request_failed":
            self.assertEqual(observed, {"confidence": "none"})
        else:
            self.assertEqual(observed, {"service": "http", "confidence": "high"})
        assessment = data["assessment"]
        if numbers is None:
            self.assertEqual(assessment["outcome"], outcome or "inconclusive", data)
            self.assertNotIn("observations", assessment)
        else:
            self.assertEqual(assessment["outcome"], "observed", data)
            self.assertEqual(assessment["observations"], dict(zip(("spec_major", "spec_minor"), numbers)))

    def test_renderer_and_off_port_endpoint(self):
        body = (HERE / "miniupnpd-root-desc.xml").read_bytes()
        self.assertIn(b'configId="666"', body)
        self.assertIn(b"<deviceList>", body)
        self.assertIn(b"MiniUPnP daemon version 2.3.9", body)
        data = self.fixture(response(body), host="inventory.invalid", ip="127.0.0.1")
        self.assert_description(data, (1, 1))
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")

    def test_supported_structure(self):
        prefixed = (
            b'\xef\xbb\xbf<?xml version="1.0" encoding="UTF-8" standalone="no"?>\r\n'
            b'<?fixture-private-instruction?>\n<u:root xmlns:u="' + NS + b'" xmlns:x="urn:fixture-private">'
            b'<extensions xmlns:u="urn:fixture-private"><u:device/></extensions>'
            b'<u:specVersion><u:major> \r\n002 </u:major><u:minor>0</u:minor></u:specVersion>'
            b'<!-- <u:major>9</u:major> --><u:device x:ignored="&lt; &amp; &#x20; &#65533;">'
            b'<u:friendlyName>M\xc3\xbcnchen &amp; Test</u:friendlyName>'
            + b'<x:extension><![CDATA[<deviceType>fixture-private-decoy</deviceType>]]></x:extension>'
            + b'<u:deviceType>' + TYPE + b'</u:deviceType></u:device></u:root><!-- trailing -->'
        )
        with_refs = VALID.replace(b"<device>", b'<device><ignored a="&apos;">&#9;&#x10000;&gt;</ignored>')
        for body in (VALID, prefixed, with_refs):
            with self.subTest(body=body):
                self.assert_description(self.fixture(response(body, media=b"application/xml")), (2, 0))

        tens = VALID.replace(b">2</major>", b">00020</major>").replace(b">0</minor>", b">0010</minor>")
        self.assert_description(self.fixture(response(tens)), (20, 10))

    def test_invalid_required_structure(self):
        for body in (
            b"<Error>" + VALID + b"</Error>",
            VALID.replace(NS, b"urn:fixture-private"),
            VALID.replace(b"<root ", b"<Root ").replace(b"</root>", b"</Root>"),
            VALID.replace(VERSION, b"<extra>" + VERSION + b"</extra>"),
            VALID.replace(VERSION, b"<!--" + VERSION + b"-->"),
            VALID.replace(VERSION, b"<![CDATA[" + VERSION + b"]]>"),
            VALID.replace(DEVICE, b"<deviceList>" + DEVICE + b"</deviceList>"),
            VALID.replace(DEVICE_TYPE, b"<deviceList>" + DEVICE + b"</deviceList>"),
            VALID.replace(DEVICE_TYPE, b"<!--" + DEVICE_TYPE + b"-->"),
            VALID.replace(DEVICE_TYPE, b"<![CDATA[" + DEVICE_TYPE + b"]]>"),
            VALID.replace(b"<major>2", b"<major><![CDATA[2]]>"),
            VALID.replace(b"<major>2", b"<major><!--2-->"),
            VALID.replace(b"<major>2", b"<major><b>2</b>"),
            VALID.replace(b"<major>2", b"<major>&#50;"),
            VALID.replace(b"<major>", b'<major xmlns="">'),
            VALID.replace(b"<specVersion>", b'<specVersion xmlns="urn:fixture-private">'),
            VALID.replace(b"<device>", b'<device xmlns="urn:fixture-private">'),
            VALID.replace(b"<deviceType>", b'<d:deviceType xmlns:d="urn:fixture-private">')
                 .replace(b"</deviceType>", b"</d:deviceType>"),
            VALID.replace(b"<major>2</major>", b""),
            VALID.replace(b"<minor>0</minor>", b""),
            VALID.replace(b"<major>2</major>", b"<major>2</major><major>2</major>"),
            VALID.replace(b"<minor>0</minor>", b'<minor>0</minor><n:minor xmlns:n="' + NS + b'">1</n:minor>'),
            VALID.replace(VERSION, VERSION * 2),
            VALID.replace(DEVICE, DEVICE * 2),
            VALID.replace(DEVICE_TYPE, DEVICE_TYPE * 2),
        ):
            with self.subTest(body=body):
                self.assert_description(self.fixture(response(body)), reason="invalid_description")

    def test_invalid_scalar_values(self):
        variants = [
            VALID.replace(b">2</major>", b">" + value + b"</major>")
            for value in (b"", b"0", b"+2", b"02 2", b"2.0", b"2147483648", b"9" * 300, b"0" * 12000 + b"x")
        ] + [
            VALID.replace(b">0</minor>", b">-1</minor>"),
            VALID.replace(b">0</minor>", b">0x10</minor>"),
        ] + [
            VALID.replace(TYPE, value)
            for value in (b"", b"urn:x", b"https://fixture-private.invalid", b"urn:ns:service:T:1",
                          b"urn:ns:device:T:0", b"urn:ns:device::1", b"urn:ns:device:T:1?x",
                          b"urn:ns:device:T%20X:2", b"urn:-ns:device:T:1", b"urn:ns:Device:T:1")
        ]
        for body in variants:
            with self.subTest(body=body):
                self.assert_description(self.fixture(response(body)), reason="invalid_description")

    def test_malformed_xml_even_outside_required_fields(self):
        for body in (
            VALID[:-1],
            VALID + b"<other/>",
            VALID + b"garbage",
            VALID.replace(b"</major>", b"</Major>"),
            VALID.replace(b"</major>", b"</majority>"),
            VALID.replace(b"<root ", b"<bad::root "),
            VALID.replace(b"<device>", b"<device a='1'a2='2'>"),
            VALID.replace(b"<device>", b"<device a='1' a='2'>"),
            VALID.replace(b"<device>", b"<device a='unclosed>"),
            VALID.replace(b"<device>", b'<device xmlns:a="urn:x" xmlns:b="urn:x" a:id="1" b:id="2">'),
            VALID.replace(b"<device>", b'<device p:id="1">'),
            VALID.replace(b"<device>", b'<device xmlns:xml="urn:fixture-private">'),
            VALID.replace(b"<device>", b'<device a="unescaped & text">'),
            VALID.replace(b"<device>", b'<device a="&#0;">'),
            VALID.replace(b"<device>", b'<device a="&#xD800;">'),
            VALID.replace(b"<device>", b'<device a="&#x110000;">'),
            VALID.replace(b"<device>", b'<device><extra>bad]]></extra>'),
            VALID.replace(b"<device>", b"<device><extra>&unknown;</extra>"),
            VALID.replace(b"<device>", b"<device><extra>\x00</extra>"),
            VALID.replace(b"<device>", b"<device><extra>\x0b</extra>"),
            VALID.replace(b"<device>", b"<device><extra>\xef\xbf\xbf</extra>"),
            VALID.replace(b"<device>", b"<device><extra><![CDATA[\xef\xbf\xbe]]></extra>"),
            VALID + b"<!--broken--comment-->",
            VALID + b"<!--unclosed",
            VALID + b"<?xml version='1.0'?>",
            b"<?XmL version='1.0'?>" + VALID,
            b"<?xml version='1.1'?>" + VALID,
            b"<?xml version='1.0' encoding='ISO-8859-1'?>" + VALID,
            b"<?xml encoding='UTF-8' version='1.0'?>" + VALID,
            VALID.replace(b"</device>", b"<x>" * 32 + b"</x>" * 32 + b"</device>"),
            VALID.replace(b"<device>", b"<device" + b"".join(f' a{i}=""'.encode() for i in range(33)) + b">"),
        ):
            with self.subTest(body=body):
                self.assert_description(self.fixture(response(body)), reason="invalid_description")

    def test_no_secondary_connections(self):
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as sink:
            url = f"http://127.0.0.1:{sink.server_address[1]}/fixture-private-secondary".encode()
            headers = b"Location: " + url + b"\r\nLink: <" + url + b'>; rel="service"\r\n'
            body = VALID.replace(VERSION, VERSION + b"<URLBase>" + url + b"</URLBase>")
            body = body.replace(DEVICE_TYPE, DEVICE_TYPE + b"<presentationURL>" + url + b"</presentationURL>")
            body = body.replace(b"</device>", b"<serviceList><service><SCPDURL>" + url
                                + b"</SCPDURL></service></serviceList></device>")
            self.assert_description(self.fixture(response(body, extra=headers)), (2, 0))
            for status in (301, 302, 303, 307, 308):
                with self.subTest(status=status):
                    self.assert_description(self.fixture(response(body, status=status, extra=headers)),
                                            reason="redirect_not_followed")
            for markup in (
                b'<!DOCTYPE root SYSTEM "' + url + b'">',
                b'<!DOCTYPE root [<!ENTITY external SYSTEM "' + url + b'">]>',
            ):
                self.assert_description(self.fixture(response(markup + body)), reason="invalid_description")
            included = OPEN + VERSION + b'<x:include xmlns:x="http://www.w3.org/2001/XInclude" href="' + url + b'"/></root>'
            self.assert_description(self.fixture(response(included)), reason="invalid_description")
            self.assertFalse(select([sink.socket], [], [], 0)[0], "secondary URL contacted")

    def test_status_media_and_framing(self):
        for status in (404, 410):
            self.assert_description(self.fixture(response(status=status)), reason="document_absent", outcome="not_matched")
        for status in (204, 206, 401, 403, 500):
            self.assert_description(self.fixture(response(status=status)), reason="unexpected_status")
        for media in (None, b"text/html", b"text/xml; charset=UTF-16", b"text/xml; charset=UTF-8; charset=UTF-8"):
            self.assert_description(self.fixture(response(media=media)), reason="unsupported_representation")
        for extra in (b"Content-Type: text/xml\r\n", b"Content-Encoding: gzip\r\n",
                      b"Content-Encoding: identity\r\nContent-Encoding: identity\r\n",
                      b"Content-Range: bytes 0-99/200\r\n"):
            self.assert_description(self.fixture(response(extra=extra)), reason="unsupported_representation")
        self.assert_description(self.fixture(response(b"<html>fixture-private-login</html>")), reason="invalid_description")
        invalid_utf8 = VALID.replace(b"</device>", b"<extra>\xff</extra></device>")
        self.assert_description(self.fixture(response(invalid_utf8)), reason="request_failed", outcome="unavailable")
        limit = VALID + b" " * (16384 - len(VALID))
        self.assert_description(self.fixture(response(limit)), (2, 0))
        self.assert_description(self.fixture(response(limit + b" ")), reason="response_truncated")
        self.assert_description(self.fixture(response(VALID, length=len(VALID) + 1)),
                                reason="request_failed", outcome="unavailable")
        chunked = (b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nTransfer-Encoding: chunked\r\n"
                   b"Connection: close\r\n\r\n" + f"{len(VALID):x}\r\n".encode() + VALID + b"\r\n")
        self.assert_description(self.fixture(chunked + b"0\r\n\r\n"), (2, 0))
        self.assert_description(self.fixture(chunked), reason="request_failed", outcome="unavailable")

    def test_dispatch_and_planning(self):
        wire = response()
        strict = {"dispatch_mode": "identity-filtered"}
        for facts in ({}, {"service": "unknown"}, {"service": "ssh", "product": "Unrelated", "confidence": 1}):
            self.assert_description(self.fixture(wire, **facts), (2, 0))
            self.fixture(wire, expected="skipped", args=strict, **facts)
        for service in ("HTTP", "http-alt"):
            self.assert_description(self.fixture(wire, args=strict, service=service), (2, 0))
        data = self.fixture(wire, args={**strict, "skip_conflicting_product_at": 0.9},
                            service="http", product="Unrelated", confidence=1)
        self.assert_description(data, (2, 0))
        for kwargs in (
            {"args": {"dispatch_mode": "disabled"}, "service": "http"},
            {"protocol": "udp", "service": "http"}, {"state": "closed"}, {"state": "filtered"}, {"port": 0},
        ):
            self.fixture(wire, expected="skipped", **kwargs)
        self.fixture(wire, expected="skipped", plan="plan: would run")
        self.fixture(wire, expected="skipped", protocol="udp", plan="script hints exclude")

    def test_invalid_args_before_io(self):
        for args in (
            {"path": "/fixture-private-path"}, {"url": "fixture-private-url"},
            {"headers": {"Host": "fixture-private-host"}}, {"credentials": "fixture-private-credentials"},
            {"service": "fixture-private-service"}, {"product": "fixture-private-product"},
            {"deviceType": "fixture-private-type"}, {"upnp-info.override": False}, {"override": False},
            {"follow_redirects": True}, {"dispatch_mode": "invalid"},
            {"skip_conflicting_product_at": 0}, {"skip_conflicting_product_at": "high"},
            {"dispatch_mode": "disabled", "path": "/fixture-private-path"},
        ):
            with self.subTest(args=args):
                self.fixture(response(), args=args, expected="error")

    def test_recomposition_and_static_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / MODULE.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring" / "compose.py"),
                 "--spec", str(HERE / "upnp-info.spec.lua"), "--output", str(output), "--check-with", CLI],
                check=True, capture_output=True, timeout=10,
            )
            self.assertEqual(output.read_bytes(), MODULE.read_bytes())
        listing = subprocess.run(
            [CLI, "--list-modules", "--dialect", "sirius", "--script", str(MODULE)],
            check=True, capture_output=True, timeout=10,
        )
        record, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(record["match"], {"protocols": ["tcp"]})
        self.assertEqual(record["warnings"], [])


if __name__ == "__main__":
    unittest.main()
