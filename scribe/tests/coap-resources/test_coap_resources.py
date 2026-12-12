#!/usr/bin/env python3
"""Verify the native CoAP resource observation with loopback and in-memory fixtures."""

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
SCRIPT = SCRIBE / "coap-resources.lua"
CLI = str(SCRIBE.parent.parent / "scribe-cli")
PATH_OPTS = b"\xbb.well-known\x04core"
INITIAL = bytes.fromhex("40015300bb2e77656c6c2d6b6e6f776e04636f7265")
SECRET_PATH = "coap-fixture-private-path"
SECRET_TITLE = "coap fixture private title"
SECRET_RT = "coap-fixture-private-rt"
ETAG = b"\xe7\xa9\x01\x02"
FINAL_LINE = "return { api_version = 1, action = action }"


def option_bytes(options):
    """Encode (number, value) pairs in ascending order with extended nibbles."""
    out, last = b"", 0
    for number, value in sorted(options, key=lambda item: item[0]):
        delta, length = number - last, len(value)
        last = number

        def nibble(n):
            if n < 13:
                return n, b""
            if n < 269:
                return 13, bytes([n - 13])
            return 14, (n - 269).to_bytes(2, "big")

        d, dx = nibble(delta)
        l, lx = nibble(length)
        out += bytes([(d << 4) | l]) + dx + lx + value
    return out


def uint(n):
    if n == 0:
        return b""
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def message(mid, payload=b"", *, code=0x45, mtype=2, version=1, tkl=0, options=(),
            token=b"", marker=True):
    first = (version << 6) | (mtype << 4) | tkl
    body = bytes([first, code]) + mid.to_bytes(2, "big") + token + option_bytes(options)
    if marker:
        body += b"\xff" + payload
    return body


def block2(num, more, szx):
    return (23, uint((num << 4) | (more << 3) | szx))


def request(num, szx):
    if num == 0:
        return INITIAL
    return (bytes([0x40, 0x01]) + (0x5300 + num).to_bytes(2, "big") + PATH_OPTS
            + bytes([0xC1, (num << 4) | szx]))


def links(count, extra=""):
    return ",".join(f"</r{i}>{extra}" for i in range(count)).encode()


def blocked(body, szx, *, etag=ETAG, size2=True):
    """Return a responder that serves body in Block2 chunks of 2**(4+szx)."""
    size = 1 << (4 + szx)
    chunks = [body[i:i + size] for i in range(0, len(body), size)] or [b""]

    def respond(packet, index):
        num = index
        more = int(num < len(chunks) - 1)
        opts = [(12, uint(40)), block2(num, more, szx)]
        if etag is not None:
            opts.append((4, etag))
        if size2 and num == 0:
            opts.append((28, uint(len(body))))
        return message(0x5300 + num, chunks[num], options=opts)

    return respond, len(chunks)


@contextmanager
def loopback(host, respond):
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
                        reply = respond(packet, len(requests) - 1)
                        if reply is not None:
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
    run_options = dict(capture_output=True, text=True, timeout=20)
    if source is None:
        return subprocess.run([*command, "--script", str(SCRIPT)], **run_options)
    with tempfile.TemporaryFile() as stream:
        stream.write(source)
        stream.seek(0)
        fd = stream.fileno()
        return subprocess.run([*command, "--script", f"/dev/fd/{fd}"],
                              pass_fds=(fd,), **run_options)


def fake_source(reply_hex_lua):
    """Module source with sirius.call replaced by a counting fake and a wrapper
    that overrides target fields from args."""
    prefix = ("local calls = 0\nlocal sirius = { call = function()\n"
              "  calls = calls + 1\n  return { data_hex = " + reply_hex_lua + " }\nend }\n").encode()
    wrapper = b"""return {
  api_version = 1,
  action = function(target, args)
    if args.host ~= nil then target.host = args.host end
    if args.ip ~= nil then target.ip = args.ip end
    if args.protocol ~= nil then target.protocol = args.protocol end
    if args.tls ~= nil then target.tls = args.tls end
    local output = action(target, args.module_args or {})
    return { verdict = "unknown", data = { calls = calls, code = output.data.reason.code } }
  end,
}"""
    source = SCRIPT.read_bytes()
    assert source.count(FINAL_LINE.encode()) == 1
    return prefix + source.replace(FINAL_LINE.encode(), wrapper)


class CoapResourcesTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(status == "error"), output)
        row, = map(json.loads, proc.stdout.splitlines())
        # The script digest is hex and could contain a short hex secret by chance.
        output = json.dumps({k: v for k, v in row.items() if k != "script_sha256"}) + proc.stderr
        for secret in (SECRET_PATH, SECRET_TITLE, SECRET_RT, "sensors", "e7a9", "%20"):
            self.assertNotIn(secret, output)
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def run_fixture(self, respond, *, host="127.0.0.1", args=None, timeout="2s"):
        with loopback(host, respond) as (port, requests):
            proc = invoke("--host", host, "--port", str(port), "--protocol", "udp",
                          "--state", "open", "--timeout", timeout,
                          "--args", json.dumps(args or {}))
        return self.decode(proc)["output"]["data"], requests

    def assert_data(self, data, observations=None, reason=None):
        self.assertEqual(data["schema_version"], 1)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "observed" if observations else "inconclusive")
        self.assertEqual(assessment["confidence"], "high" if observations else "none")
        if observations is None:
            self.assertNotIn("observations", assessment)
        else:
            self.assertEqual(assessment["observations"], observations)
        self.assertEqual(data["reason"]["status"], "unknown")
        self.assertEqual(data["reason"]["code"], reason or "observed")

    def single(self, payload, **kwargs):
        opts = kwargs.pop("options", [(12, uint(40))])
        return lambda packet, index: message(0x5300, payload, options=opts, **kwargs)

    def test_single_response_counts_and_privacy(self):
        body = (f'</{SECRET_PATH}>;rt="{SECRET_RT}";title="{SECRET_TITLE}";ct=0;obs,'
                '</sensors/temp>;if=sensor;obs;sz=12,'
                '</q>;anchor="/a\\"b";rel=alternate,'
                '<coap://[2001:db8::1]:5683/x?y=1&z=%20>;ct=40;title="café"').encode()
        data, requests = self.run_fixture(self.single(body))
        self.assert_data(data, {"resource_count": 4, "block2_complete": True,
                                "block_count": 1, "obs_link_count": 2})
        self.assertEqual(requests, [INITIAL])

    def test_content_format_optional_and_unknown_options_skipped(self):
        body = b"</a>,</b>;obs=1"
        expected = {"resource_count": 2, "block2_complete": True, "block_count": 1,
                    "obs_link_count": 1}
        for opts in ([], [(28, uint(15))], [(300, b"x"), (12, uint(40))],
                     [(8, b"loc"), (60, uint(100)), (2048, b"")]):
            with self.subTest(opts=opts):
                data, _ = self.run_fixture(self.single(body, options=opts))
                self.assert_data(data, expected)

    def test_block2_reassembly(self):
        body = links(40, ";rt=x")
        respond, count = blocked(body, 2)
        data, requests = self.run_fixture(respond)
        self.assertGreater(count, 1)
        self.assert_data(data, {"resource_count": 40, "block2_complete": True,
                                "block_count": count, "obs_link_count": 0})
        self.assertEqual(requests, [request(n, 2) for n in range(count)])

    def test_block2_without_etag_and_single_block(self):
        respond, count = blocked(links(3), 6, etag=None, size2=False)
        self.assertEqual(count, 1)
        data, requests = self.run_fixture(respond)
        self.assert_data(data, {"resource_count": 3, "block2_complete": True,
                                "block_count": 1, "obs_link_count": 0})
        self.assertEqual(requests, [INITIAL])

    def test_sixteen_block_limit(self):
        body = b",".join([b"</aaaaaaaaaaa>"] * 17)  # 254 bytes: 15 full blocks + 14
        respond, count = blocked(body, 0)
        self.assertEqual(count, 16)
        data, requests = self.run_fixture(respond)
        self.assert_data(data, {"resource_count": 17, "block2_complete": True,
                                "block_count": 16, "obs_link_count": 0})
        self.assertEqual(requests, [request(n, 0) for n in range(16)])

        def endless(packet, index):
            return message(0x5300 + index, b"</aaaaaaaaaaaa>,",
                           options=[block2(index, 1, 0)])
        data, requests = self.run_fixture(endless)
        self.assert_data(data, reason="block2_incomplete")
        self.assertEqual(requests, [request(n, 0) for n in range(16)])

    def test_too_many_resources(self):
        respond, count = blocked(links(1025), 6)
        data, _ = self.run_fixture(respond)
        self.assert_data(data, reason="too_many_resources")
        respond, count = blocked(links(1024), 6)
        data, requests = self.run_fixture(respond)
        self.assert_data(data, {"resource_count": 1024, "block2_complete": True,
                                "block_count": count, "obs_link_count": 0})
        self.assertEqual(len(requests), count)

    def test_block2_invariants(self):
        chunk = b"</" + b"a" * 28 + b">,"
        final = b"</z>"

        def make(mutate):
            def respond(packet, index):
                num, more, szx, payload, etag = index, 1 if index == 0 else 0, 1, \
                    chunk if index == 0 else final, ETAG
                fields = dict(num=num, more=more, szx=szx, payload=payload, etag=etag,
                              mid=0x5300 + index, code=0x45, block=True)
                mutate(index, fields)
                opts = [(12, uint(fields.get("ct", 40)))]
                if fields["block"]:
                    opts.append(block2(fields["num"], fields["more"], fields["szx"]))
                if fields["etag"] is not None:
                    opts.append((4, fields["etag"]))
                return message(fields["mid"], fields["payload"], code=fields["code"], options=opts)
            return respond

        def at(i, **changes):
            def mutate(index, fields):
                if index == i:
                    fields.update(changes)
            return mutate

        good, requests = self.run_fixture(make(lambda i, f: None))
        self.assert_data(good, {"resource_count": 2, "block2_complete": True,
                                "block_count": 2, "obs_link_count": 0})
        self.assertEqual(requests, [request(0, 1), request(1, 1)])
        cases = {
            "first_num": at(0, num=1),
            "follow_num": at(1, num=2),
            "szx_change": at(1, szx=0),
            "szx_reserved": at(0, szx=7),
            "etag_change": at(1, etag=b"\x01"),
            "etag_drop": at(1, etag=None),
            "etag_added": lambda i, f: f.update(etag=None if i == 0 else ETAG),
            "short_nonfinal": at(0, payload=chunk[:-1]),
            "long_nonfinal": at(0, payload=chunk + b"x"),
            "oversize_final": at(1, payload=b"</" + b"z" * 40 + b">"),
            "missing_block2": at(1, block=False),
            "followup_mid": at(1, mid=0x5300),
            "followup_code": at(1, code=0x84),
            "followup_content_format": at(1, ct=41),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                data, _ = self.run_fixture(make(mutate))
                self.assert_data(data, reason="block2_incomplete")

    def test_status_mappings(self):
        cases = [
            (lambda p, i: bytes.fromhex("60005300"), "separate_response_unsupported"),
            (lambda p, i: message(0x5300, code=0x84, marker=False), "resource_not_found"),
            (lambda p, i: message(0x5300, b"x", code=0x84), "resource_not_found"),
            (lambda p, i: p, "not_coap"),
            (lambda p, i: message(0x5300, b"</a>", code=0x01), "not_coap"),
            (lambda p, i: message(0x5300, b"</a>", version=2), "not_coap"),
            (lambda p, i: message(0x5301, b"</a>"), "not_coap"),
            (lambda p, i: message(0x5300, b"</a>", tkl=1, token=b"\x01"), "not_coap"),
            (lambda p, i: message(0x5300, b"</a>", mtype=0), "not_coap"),
            (lambda p, i: message(0x5300, b"</a>", mtype=3), "not_coap"),
            (lambda p, i: bytes.fromhex("6000530000"), "not_coap"),
            (lambda p, i: bytes.fromhex("610053"), "not_coap"),
            (lambda p, i: b"x", "not_coap"),
            (lambda p, i: message(0x5300, b"</a>", code=0xa0), "unexpected_code"),
            (lambda p, i: message(0x5300, b"</a>", code=0x44), "unexpected_code"),
            (lambda p, i: message(0x5300, b"</a>", options=[(12, uint(0))]),
             "unexpected_content_format"),
            (lambda p, i: message(0x5300, b"</a>", options=[(12, uint(50))]),
             "unexpected_content_format"),
        ]
        for respond, reason in cases:
            with self.subTest(reason=reason, reply=respond(INITIAL, 0).hex()):
                data, requests = self.run_fixture(respond)
                self.assert_data(data, reason=reason)
                self.assertEqual(requests, [INITIAL])

    def test_malformed_options(self):
        header = bytes.fromhex("60455300")
        for raw in (
            header,                                  # no payload marker
            header + b"\xff",                        # marker with empty payload
            header + b"\xc1",                        # truncated option value
            header + b"\xd0",                        # missing extended delta byte
            header + b"\xe0\x00",                    # short two-byte delta
            header + b"\xf0\xff</a>",                # reserved delta nibble
            header + b"\x1f</a>",                    # reserved length nibble
            header + b"\xc3\x00\x00\x28\xff</a>",    # oversize Content-Format
            header + b"\xc1\x28\x01\x28\xff</a>",    # repeated Content-Format
            header + b"\x40\xff</a>",                # empty ETag
            header + b"\xd4\x0a\x00\x00\x00\x00\xff</a>",  # oversize Block2
            header + b"\xd1\x0a\x02\x01\x01\xff</a>",      # repeated Block2
        ):
            with self.subTest(raw=raw.hex()):
                data, _ = self.run_fixture(lambda p, i, raw=raw: raw)
                self.assert_data(data, reason="invalid_response")

    def test_link_format_grammar(self):
        valid = {
            b"</a>": (1, 0), b"</a>;obs": (1, 1), b"</a>;OBS;obs": (1, 1),
            b"</a>;ct=40;rt=\"x y\",</b>;obs=\"\"": (2, 1),
            b"<a?b=c>;title=\"\\\\\"": (1, 0), b"</a>;sz=1,</b>": (2, 0),
        }
        for body, (count, obs) in valid.items():
            with self.subTest(body=body):
                data, _ = self.run_fixture(self.single(body))
                self.assert_data(data, {"resource_count": count, "block2_complete": True,
                                        "block_count": 1, "obs_link_count": obs})
        for body in (b"</a", b"/a>", b"<>", b"</a>,", b",</a>", b"</a>,,</b>", b"</a> ",
                     b" </a>", b"</a>;", b"</a>;=1", b"</a>;rt=", b"</a>;rt=\"x",
                     b"</a>;rt=\"x\\", b"</a>;rt=x y", b"</<a>", b"</a b>", b"</a>;rt=<x>",
                     b"</a>;rt=\"\x01\"", b"</a>\n", b"</a></b>", b"</a>;rt=\"x\"y",
                     b"</a>;r t=1", b"\xff\xfe", "</café>".encode()):
            with self.subTest(body=body):
                data, _ = self.run_fixture(self.single(body))
                self.assert_data(data, reason="invalid_link_format")

    def test_timeout_and_ipv6(self):
        # udp.exchange waits up to five seconds; the script deadline must exceed it.
        data, requests = self.run_fixture(lambda p, i: None, timeout="7s")
        self.assert_data(data, reason="transport_error")
        self.assertEqual(requests, [INITIAL])
        data, requests = self.run_fixture(self.single(b"</a>"), host="::1")
        self.assert_data(data, {"resource_count": 1, "block2_complete": True,
                                "block_count": 1, "obs_link_count": 0})
        data, _ = self.run_fixture(lambda p, i: bytes(2049), timeout="1s")
        self.assert_data(data, reason="transport_error")

    def test_rejected_args_send_nothing(self):
        for args in ({"x": 1}, {"uri": "/.well-known/core"}, {"timeout": 1}):
            with self.subTest(args=args):
                data, requests = self.run_fixture(self.single(b"</a>"), args=args)
                self.assert_data(data, reason="invalid_args")
                self.assertEqual(requests, [])

    def test_guards_without_network(self):
        source = fake_source('"' + message(0x5300, b"</a>").hex() + '"')
        cases = [
            ({"host": "127.0.0.1"}, "observed", 1),
            ({"host": "127.255.255.254"}, "observed", 1),
            ({"host": "::1"}, "observed", 1),
            ({"host": "192.0.2.3"}, "observed", 1),
            ({"host": "2001:db8::1"}, "observed", 1),
            ({"host": "fe80::1"}, "observed", 1),
            ({"host": "::ffff:192.0.2.1"}, "observed", 1),
            ({"host": "::ffff:c000:201"}, "observed", 1),
            ({"host": "fixture.invalid", "ip": "127.0.0.1"}, "observed", 1),
            ({"host": "0.0.0.0"}, "unicast_ip_required", 0),
            ({"host": "0.1.2.3"}, "unicast_ip_required", 0),
            ({"host": "224.0.1.187"}, "unicast_ip_required", 0),
            ({"host": "239.255.255.250"}, "unicast_ip_required", 0),
            ({"host": "240.0.0.1"}, "unicast_ip_required", 0),
            ({"host": "255.255.255.255"}, "unicast_ip_required", 0),
            ({"host": "::"}, "unicast_ip_required", 0),
            ({"host": "::0"}, "unicast_ip_required", 0),
            ({"host": "ff02::fd"}, "unicast_ip_required", 0),
            ({"host": "FF05::FD"}, "unicast_ip_required", 0),
            ({"host": "::ffff:0.0.0.0"}, "unicast_ip_required", 0),
            ({"host": "::ffff:0:0"}, "unicast_ip_required", 0),
            ({"host": "::ffff:224.0.1.187"}, "unicast_ip_required", 0),
            ({"host": "::ffff:e000:1bb"}, "unicast_ip_required", 0),
            ({"host": "::ffff:255.255.255.255"}, "unicast_ip_required", 0),
            ({"host": "::ffff:240.0.0.1"}, "unicast_ip_required", 0),
            ({"host": "::224.0.1.187"}, "unicast_ip_required", 0),
            ({"host": "fixture.invalid"}, "unicast_ip_required", 0),
            ({"host": "127.0.0.1", "ip": "224.0.1.187"}, "unicast_ip_required", 0),
            ({"host": "127.0.0.01"}, "unicast_ip_required", 0),
            ({"host": "2001::db8::1"}, "unicast_ip_required", 0),
            ({"host": "1:2:3:4:5:6:7:8:9"}, "unicast_ip_required", 0),
            ({"host": "fe80::1%lo0"}, "unicast_ip_required", 0),
            ({"protocol": "tcp"}, "endpoint_mismatch", 0),
            ({"tls": True}, "tls_forbidden", 0),
            ({"module_args": {"x": 1}}, "invalid_args", 0),
        ]
        for args, code, calls in cases:
            with self.subTest(args=args):
                proc = invoke("--host", "127.0.0.1", "--protocol", "udp", "--port", "5683",
                              "--args", json.dumps(args), source=source)
                data = self.decode(proc)["output"]["data"]
                self.assertEqual(data, {"calls": calls, "code": code})

    def test_hex_validation_without_network(self):
        for reply in ('"zz"', '"405"', "nil", '"' + message(0x5300, b"</a>").hex().upper() + '"'):
            with self.subTest(reply=reply):
                proc = invoke("--host", "127.0.0.1", "--protocol", "udp", "--port", "5683",
                              source=fake_source(reply))
                data = self.decode(proc)["output"]["data"]
                expected = "observed" if reply.isupper() else "transport_error"
                self.assertEqual(data, {"calls": 1, "code": expected})

    def test_cli_metadata(self):
        checked = invoke("--check")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        listing = invoke("--list-modules")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        row, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["udp"]})
        self.assertEqual(row["warnings"], [])
        source = SCRIPT.read_text()
        self.assertTrue(source.startswith(
            "-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT\n"
            '-- scribe: {"match":{"protocols":["udp"]}}\n'))
        self.assertIn('"40015300bb2e77656c6c2d6b6e6f776e04636f7265"', source)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", default=CLI)
    options, unittest_args = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *unittest_args])
