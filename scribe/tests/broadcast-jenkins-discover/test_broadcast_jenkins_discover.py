#!/usr/bin/env python3
"""Verify the native Jenkins UDP observation with loopback and in-memory fixtures."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "broadcast-jenkins-discover.lua"
SPEC = HERE / "broadcast-jenkins-discover.spec.lua"
REQUEST = b"JENKINSUDP"
VERSION = b"<version>2.164</version>"
PRIVATE_URL = b"https://jenkins-fixture-private.invalid/a?x=1&amp;y=2"
PRIVATE_ID = b"jenkins-fixture-private-7f243b"
CLI = str(SCRIBE.parent.parent / "scribe-cli")


def document(*fields):
    return b"<hudson>" + b"".join(fields) + b"</hudson>"


@contextmanager
def loopback(host, replies):
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.bind((host, 0))
        requests = []
        done = Event()
        errors = []

        def serve():
            try:
                while True:
                    ready, _, _ = select.select([udp], [], [], 0.01)
                    if ready:
                        packet, peer = udp.recvfrom(65535)
                        requests.append(packet)
                        if len(requests) == 1:
                            for reply in replies:
                                udp.sendto(reply, peer)
                    elif done.is_set():
                        return
            except OSError as error:
                errors.append(error)

        worker = Thread(target=serve)
        worker.start()
        try:
            yield udp.getsockname()[1], requests
        finally:
            done.set()
            worker.join()
            if errors:
                raise errors[0]


def invoke(*options, source=None):
    command = [CLI, "--dialect", "sirius", *options]
    run_options = dict(capture_output=True, text=True, timeout=10)
    if source is None:
        return subprocess.run([*command, "--script", str(SCRIPT)], **run_options)
    # Scribe requires a regular file. Pass an anonymous file descriptor so
    # generated fixture variants leave no files in the checkout.
    with tempfile.TemporaryFile() as stream:
        stream.write(source)
        stream.seek(0)
        fd = stream.fileno()
        return subprocess.run([*command, "--script", f"/dev/fd/{fd}"],
                              pass_fds=(fd,), **run_options)


class JenkinsDiscoveryTest(unittest.TestCase):
    def decode(self, proc, status):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(status == "error"), output)
        for secret in (b"jenkins-fixture-private", PRIVATE_ID, PRIVATE_URL,
                       b"<hudson>", b"<url>", b"<server-id>"):
            self.assertNotIn(secret.decode(), output)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def fixture(self, *replies, host="127.0.0.1", options=(), args=None,
                status="completed", source=None):
        with loopback(host, replies) as (port, requests):
            proc = invoke("--host", host, "--port", str(port), "--protocol", "udp",
                          "--state", "open", "--timeout", "1s", "--args", json.dumps(args or {}),
                          *options, source=source)
        row = self.decode(proc, status)
        self.assertEqual(requests, [REQUEST] if status == "completed" else [])
        return row["output"]

    def assert_observation(self, data, observations=None, *, reason=None, received=0,
                           succeeded=1):
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown", data)
        self.assertEqual(assessment["outcome"], "observed" if observations else "inconclusive", data)
        self.assertEqual(assessment["confidence"], "high" if observations else "none", data)
        if observations is None:
            self.assertNotIn("observations", assessment)
        else:
            self.assertEqual(assessment["observations"], observations)
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        self.assertEqual(data["reason"]["code"], reason or ("observed" if observations else "invalid_response"))
        self.assertEqual(data["io"], {
            "requests_attempted": 1, "requests_succeeded": succeeded,
            "requests_failed": 1 - succeeded, "bytes_received": received, "max_requests": 1,
        })

    def assert_wire(self, reply, observations=None, *, reason=None, delivered=True, **options):
        data = self.fixture(reply, **options)["data"]
        self.assert_observation(data, observations, reason=reason,
                                received=len(reply) if delivered else 0, succeeded=int(delivered))

    def test_metadata_and_privacy(self):
        reply = document(
            VERSION, b"<url>" + PRIVATE_URL + b"</url>",
            b"<server-id>" + PRIVATE_ID + b"</server-id>",
            b"<slave-port>50000</slave-port>",
            '<métadonnées flag="a>b &amp; c &quot; &#x20;"><version>9.9</version><ignored/></métadonnées>'.encode(),
        ) + b" \t\r\n"
        self.assert_wire(reply, {"version": "2.164", "agent_port": 50000})

    def test_version_variants(self):
        for version in ("2.164", "2.164.1", "2.200-SNAPSHOT", "2.200-rc1", "2.200-beta-2",
                        "2.200-alpha", "2.200.1-alpha4", "2." + "0" * 62):
            with self.subTest(version=version):
                reply = document(f"<version>{version}</version>".encode())
                self.assert_wire(reply, {"version": version})

    def test_optional_agent_port(self):
        cases = (
            (b"", None), (b"<slave-port/>", None), (b"<slave-port></slave-port>", None),
            (b"<slave-port>1</slave-port>", 1), (b"<slave-port>65535</slave-port>", 65535),
            (b"<slave-port>00001</slave-port>", 1),
            (b"<slave-port>1</slave-port><slave-port/>", None),
            (b"<slave-port a='x'>1</slave-port>", None),
            (b"<ignored><slave-port>1</slave-port></ignored>", None),
        )
        for literal in (b"0", b"-1", b"+1", b"65536", b"000001", b"50000.0", b"1e4", b" 1",
                        b"1\n", b"&#49;", b"<n>1</n>"):
            cases += ((b"<slave-port>" + literal + b"</slave-port>", None),)
        for field, port in cases:
            with self.subTest(field=field):
                expected = {"version": "2.164"}
                if port is not None:
                    expected["agent_port"] = port
                self.assert_wire(document(VERSION, field), expected)

    def test_invalid_xml_and_required_version(self):
        good = document(VERSION)
        replies = [
            b"", document(), document(VERSION, VERSION), document(b"<x>" + VERSION + b"</x>"),
            document(VERSION, b"<version/>"), document(b"<version a='1'>2.164</version>"),
            good.replace(b"<hudson>", b'<hudson attr="1">'), b" " + good, good + b"junk",
            good + good, good.replace(b"</hudson>", b"</hudson >"),
            b"<?xml version='1.0'?>" + good,
            document(VERSION, b"<?target data?>"), document(VERSION, b"<!-- comment -->"),
            document(VERSION, b"<x><![CDATA[ignored]]></x>"),
            document(b"<!DoCtYpE hudson>", VERSION), document(VERSION, b"<HtMl/>"),
            document(VERSION, b"<slave-port"), document(VERSION, b"<slave-port>1"),
            good[:-3], document(VERSION, b"<x><y></x></y>"), document(VERSION, b"<x a=x/>"),
            document(VERSION, b"<x a='1' a='2'/>"), document(VERSION, b"<x a='<'/>"),
            document(VERSION, b"<x a='&unknown;'/>"), document(VERSION, b"<x a='1'b='2'/>"),
            document(VERSION, b"<x>bad < text</x>"), document(VERSION, b"<x>bad & text</x>"),
            document(VERSION, b"<x>&#0;</x>"), document(VERSION, b"<x>abc]]></x>"),
            document(VERSION, "<x>\ufffe</x>".encode()), document(VERSION, b"\x0b"),
            document(VERSION, b"<x>" * 16 + b"</x>" * 16),
            document(VERSION, b"<x/>" * 127),
        ]
        for literal in (b"", b"2", b"2..164", b"2.1.2.3", b" 2.164", b"2.164\n", b"2.164-rc-",
                        b"2.164-snapshot", b"2.164-final", b"2.164-rc--1", b"2.&#49;64",
                        b"2.<n>164</n>", b"2." + b"0" * 63, "２.164".encode()):
            replies.append(document(b"<version>" + literal + b"</version>"))
        for reply in replies:
            with self.subTest(reply=reply):
                self.assert_wire(reply)

    def test_wire_boundaries(self):
        base = document(VERSION, b"<x></x>")
        suffix = b"</x></hudson>"
        cap = base[:-len(suffix)] + b"x" * (4096 - len(base)) + suffix
        self.assertEqual(len(cap), 4096)
        self.assert_wire(cap, {"version": "2.164"})
        self.assert_wire(cap + b" ", reason="transport_error", delivered=False)
        self.assert_wire(document(VERSION, b"<x>\xff</x>"), reason="transport_error", delivered=False)
        data = self.fixture(b"invalid", document(VERSION))["data"]
        self.assert_observation(data, received=len(b"invalid"))

    def test_ipv6_and_pinned_address(self):
        self.assert_wire(document(VERSION), {"version": "2.164"}, host="::1")
        self.assert_wire(document(VERSION), {"version": "2.164"},
                         options=("--host", "jenkins-fixture.invalid", "--ip", "127.0.0.1"))

    def test_dispatch_and_args(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for options, args, reason in (
            ((), {"dispatch_mode": "disabled"}, "dispatch_disabled"),
            ((), strict, "identity_missing"),
            (("--service", "http"), strict, "identity_mismatch"),
            (("--tls",), {}, "tls_unsupported_for_udp"),
        ):
            with self.subTest(options=options, args=args):
                output = self.fixture(document(VERSION), options=options, args=args, status="skipped")
                self.assertIn(f"code={reason} ", output["logs"])
        for options in (("--service", "jenkins"), ("--product", "Hudson")):
            self.assert_wire(document(VERSION), {"version": "2.164"}, options=options,
                             args={**strict, "skip_conflicting_product_at": 0.8})
        for args in ({"address": "127.0.0.1"}, {"timeout": 1}, {"dispatch_mode": "bogus"},
                     {"skip_conflicting_product_at": 0}, {"ipv4_prefix_length": -1},
                     {"ipv4_prefix_length": 33}, {"ipv4_prefix_length": 24.5},
                     {"ipv4_prefix_length": True}, {"ipv4_prefix_length": "24"}):
            with self.subTest(args=args):
                self.fixture(document(VERSION), args=args, status="error")

    def test_unicast_guard_without_network(self):
        # Exercise the module's real dispatch path with a fake exchange counter.
        # A guard regression cannot send a packet to any candidate address.
        fake_host = b"""
local calls = 0
local sirius = {
  call = function()
    calls = calls + 1
    return { data = "<hudson><version>2.164</version></hudson>" }
  end,
}
"""
        wrapper = b"""local module = ObservationCore.compose(MODULE_SPEC)
return {
  api_version = 1,
  action = function(target, args)
    target.host, target.ip = args.host, args.ip
    local output = module.action(target, { ipv4_prefix_length = args.prefix })
    return { verdict = "unknown", data = { calls = calls, code = output.data.reason.code } }
  end,
}
"""
        source = fake_host + SCRIPT.read_bytes().replace(b"return ObservationCore.compose(MODULE_SPEC)", wrapper)
        cases = [
            ("255.255.255.255", "", 32, False), ("239.77.124.213", "", None, False),
            ("224.0.0.1", "", None, False), ("ff02::1", "", None, False),
            ("fixture.invalid", "", None, False), ("0.0.0.0", "", None, False),
            ("::", "", None, False), ("127.0.0.1", "239.77.124.213", None, False),
            ("192.0.2.3", "", None, False), ("192.0.2.3", "", 30, False),
            ("192.0.2.3", "", 31, True), ("192.0.2.3", "", 24, True),
            ("192.0.2.0", "", 24, False), ("127.0.0.1", "", None, True),
            ("::1", "", None, True), ("2001:db8::1", "", None, True),
            ("2001::db8::1", "", None, False),
        ]
        for host, ip, prefix, allowed in cases:
            with self.subTest(host=host, ip=ip, prefix=prefix):
                proc = invoke("--host", "127.0.0.1", "--protocol", "udp", "--port", "33848",
                              "--args", json.dumps(dict(host=host, ip=ip, prefix=prefix)),
                              source=source)
                data = self.decode(proc, "completed")["output"]["data"]
                self.assertEqual(data, {
                    "calls": int(allowed), "code": "observed" if allowed else "unicast_ip_required",
                })

    def test_fixed_accessor_and_budget(self):
        source = SCRIPT.read_bytes()
        call = b"local reply = ctx.jenkins_udp_discovery()"
        self.assertEqual(source.count(call), 1)
        with_arg = source.replace(call, b"local reply = ctx.jenkins_udp_discovery(nil)")
        self.fixture(document(VERSION), source=with_arg, status="error")
        twice = source.replace(call, b"ctx.jenkins_udp_discovery()\n  " + call)
        self.assert_wire(document(VERSION), reason="request_budget_exceeded", source=twice)

    def test_explicitly_truncated_capability_result(self):
        source = b"""
local sirius = { call = function(capability, probe, limit)
  assert(capability == "udp.exchange" and probe == "JENKINSUDP" and limit == 4096)
  return { data = "<hudson><version>2.164</version></hudson>", truncated = true }
end }
""" + SCRIPT.read_bytes()
        proc = invoke("--host", "127.0.0.1", "--protocol", "udp", "--port", "33848", source=source)
        data = self.decode(proc, "completed")["output"]["data"]
        self.assert_observation(data, reason="response_incomplete", received=len(document(VERSION)))

    def test_recomposition_and_cli_metadata(self):
        # Compose in memory for byte parity without writing a second output file.
        command = (
            "import sys; from pathlib import Path; from compose import compose_source; "
            "sys.stdout.buffer.write(compose_source(Path(sys.argv[1]).read_text()).encode())"
        )
        proc = subprocess.run([sys.executable, "-B", "-c", command, str(SPEC)],
                              cwd=SCRIBE / "authoring", check=True, capture_output=True, timeout=10)
        self.assertEqual(proc.stdout, SCRIPT.read_bytes())
        checked = invoke("--check")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        listing = invoke("--list-modules")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        row, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["udp"]})
        self.assertEqual(row["warnings"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", default=CLI)
    options, unittest_args = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *unittest_args])
