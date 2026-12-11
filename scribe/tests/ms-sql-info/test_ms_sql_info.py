#!/usr/bin/env python3
"""Exercise the composed module through a Scribe CLI, using only loopback sockets."""

from contextlib import ExitStack
import errno
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
from threading import Event, Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "ms-sql-info.lua"
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
EXPECT_CONFIDENCE = os.environ.get("SCRIBE_EXPECT_CONFIDENCE")
REQUEST = bytes.fromhex("04 4d 53 53 51 4c 53 45 52 56 45 52 00")
VERSION_KEY = "browser_declared_default_instance_version"

# [MC-SQLR] 4.2 shape with a synthetic server and the requested default name.
REFERENCE = b"ServerName;FixtureSQL;InstanceName;MSSQLSERVER;IsClustered;No;Version;9.00.1399.06"
PIPE = rb"np;\\SQL\pipe\FixturePipe"


def frame(payload):
    return b"\x05" + len(payload).to_bytes(2, "little") + payload


def record(*transports, prefix=REFERENCE):
    return b";".join((prefix, *transports)) + b";;"


def invoke(script=SCRIPT, *options):
    return subprocess.run(
        [CLI, "--dialect", "sirius", "--script", str(script), *options],
        capture_output=True, text=True, timeout=10,
    )


class Loopback:
    def __init__(self, stack, host="127.0.0.1"):
        self.requests = []
        self.replies = None
        self.done = Event()
        family = socket.AF_INET6 if ":" in host else socket.AF_INET

        def listened_pair():
            # Ephemeral TCP and UDP ports are assigned independently.
            for _ in range(10):
                with ExitStack() as attempt:
                    tcp = attempt.enter_context(socket.socket(family, socket.SOCK_STREAM))
                    tcp.bind((host, 0))
                    port = tcp.getsockname()[1]
                    udp = attempt.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                    try:
                        udp.bind((host, port))
                    except OSError as error:
                        if error.errno != errno.EADDRINUSE:
                            raise
                        continue
                    tcp.listen()
                    stack.enter_context(attempt.pop_all())
                    return tcp, udp, port
            raise RuntimeError("Could not bind a TCP and UDP socket to the same loopback port")

        self.host = host
        self.tcp, self.udp, self.port = listened_pair()
        self.secondary_tcp, self.secondary_udp, self.secondary_port = listened_pair()
        self.thread = Thread(target=self.serve)
        stack.callback(self.finish)
        self.thread.start()

    def serve(self):
        while True:
            ready, _, _ = select.select([self.udp], [], [], 0.01)
            if ready:
                packet, peer = self.udp.recvfrom(65535)
                self.requests.append(packet)
                if len(self.requests) == 1 and self.replies is not None:
                    for reply in self.replies:
                        self.udp.sendto(reply, peer)
            elif self.done.is_set():
                return

    def finish(self):
        self.done.set()
        self.thread.join()
        ready, _, _ = select.select([self.tcp, self.secondary_tcp, self.secondary_udp], [], [], 0)
        if ready:
            raise AssertionError("Unexpected same-port TCP or secondary endpoint traffic")

    @property
    def standard_reply(self):
        return frame(record(f"tcp;{self.secondary_port}".encode()))


class SQLBrowserTest(unittest.TestCase):
    def decode(self, proc, returncode=0):
        output_text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, returncode, output_text)
        for sentinel in ("test-private-", "FixtureSQL", "FixturePipe", "IsClustered", "ServerName", "InstanceName", "\\pipe\\",
                         "JSON data must contain valid UTF-8 strings"):
            self.assertNotIn(sentinel, output_text)
        records = [json.loads(line) for line in proc.stdout.splitlines()]
        for row in records:
            self.assertEqual(row["verdict"], "unknown", row)
            self.assertFalse(row.get("findings"))
            self.assertFalse(row.get("output", {}).get("findings"))
        return records

    def run_fixture(self, reply="standard", *, expected="completed", options=(), args=None,
                    script=SCRIPT, host="127.0.0.1"):
        with ExitStack() as stack:
            fixture = Loopback(stack, host)
            if reply == "standard":
                fixture.replies = [fixture.standard_reply]
            elif reply is not None:
                fixture.replies = reply if isinstance(reply, list) else [reply]
            timeout = "6s" if reply is None else "1s"
            proc = invoke(
                script, "--host", host, "--port", str(fixture.port), "--protocol", "udp",
                "--state", "open", "--timeout", timeout, "--args", json.dumps(args or {}), *options,
            )
        row, = self.decode(proc, int(expected == "error"))
        self.assertEqual(row["status"], expected, row)
        self.assertEqual(fixture.requests, [REQUEST] if expected == "completed" else [])
        if expected == "completed":
            data = row["output"]["data"]
            for secret in (fixture.host, str(fixture.secondary_port)):
                self.assertNotIn(secret, json.dumps(data["assessment"]))
            self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
            self.assertEqual(data["module"]["transport"], "udp")
            return data

    def assert_observation(self, data, version=None, code="invalid_response", received=0):
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown", data)
        self.assertEqual(assessment["outcome"], "observed" if version else "inconclusive", data)
        self.assertEqual(assessment["confidence"], "high" if version else "none")
        self.assertEqual(assessment.get("observations", {}), {VERSION_KEY: version} if version else {})
        self.assertEqual(data["reason"]["code"], "observed" if version else code)
        delivered = int(code != "transport_error")
        self.assertEqual(data["io"], {
            "requests_attempted": 1, "requests_succeeded": delivered,
            "requests_failed": 1 - delivered, "bytes_received": received, "max_requests": 1,
        })

    def test_reference_and_supported_records(self):
        cases = (
            (record(b"tcp;57137"), "9.00.1399.06"),
            (record(rb"np;\\S\pipe\sql\query", b"tcp;1433"), "9.00.1399.06"),
            (record(PIPE, b"tcp;1433", prefix=REFERENCE.replace(b"9.00.1399.06", b"16.0.1000")), "16.0.1000"),
            (record(b"tcp;65535", PIPE), "9.00.1399.06"),
            (record(prefix=REFERENCE.lower()), "9.00.1399.06"),
        )
        for payload, version in cases:
            with self.subTest(payload=payload):
                response = frame(payload)
                self.assert_observation(self.run_fixture(response), version, received=len(response))

    def test_ipv6_and_pinned_address(self):
        self.assertEqual(self.run_fixture(options=("--host", "localhost", "--ip", "127.0.0.1"))[
            "assessment"]["observations"], {VERSION_KEY: "9.00.1399.06"})
        self.assertEqual(self.run_fixture(host="::1", options=("--host", "0:0:0:0:0:0:0:1"))[
            "assessment"]["observations"], {VERSION_KEY: "9.00.1399.06"})

    def test_reject_malformed_frames_and_records(self):
        valid = frame(record(b"tcp;1433"))
        payloads = (
            b"", record()[:-1], record() + b"\x00", record() + b";",
            record(b"udp;1434"), record(b"via;legacy"), record(b"tcp;0"),
            record(b"tcp;65536"), record(b"tcp;+1433"), record(b"tcp;"),
            record(b"np;"), record(b"np;Version"), record(rb"np;\\S\pipe\x", rb"NP;\\S\pipe\y"),
            record(rb"np;\\S\pipe\\query"), record(rb"np;\\S\pipe\sql\\query"),
            record(b"tcp;1433", b"TCP;1433"),
            record(b"tcp;1433", b"TCP;1444"), record(b"Version;12.0.0"),
            record(prefix=REFERENCE.replace(b"MSSQLSERVER", b"MSSQLSERVEr2")),
            record(prefix=REFERENCE.replace(b"ServerName;FixtureSQL;InstanceName;MSSQLSERVER",
                                            b"InstanceName;MSSQLSERVER;ServerName;FixtureSQL")),
            record(prefix=REFERENCE.replace(b"IsClustered;No", b"IsClustered;Unknown")),
            record(prefix=REFERENCE.replace(b"IsClustered;No", b"InstanceName;MSSQLSERVER")),
            record(prefix=REFERENCE.replace(b"FixtureSQL", b"")),
            record(prefix=REFERENCE.replace(b"FixtureSQL", b" ")),
            record(prefix=REFERENCE.replace(b"FixtureSQL", "café".encode())),
        )
        versions = (b"", b".", b"16", b"16.0", b"16..0", b".16.0.1", b"16.0.1.",
                    b"16.0.1.2.3", b"16.0.1000beta", b"16.0.123456789012345")
        frames = [b"\x04" + valid[1:], b"\x05", valid[:1] + valid[1:3][::-1] + valid[3:],
                  valid + b"x", valid[:-1]]
        frames.extend(frame(payload) for payload in payloads)
        # Pad two records to a UTF-8-safe total length to reach the Lua parser.
        tiny = record(prefix=REFERENCE.replace(b"FixtureSQL", b"S").replace(b"9.00.1399.06", b"1.0.0"))
        padding = b"A" * (256 - len(record(PIPE)) - len(tiny))
        frames.append(frame(record(PIPE + padding) + tiny))
        frames.extend(frame(record(prefix=REFERENCE.replace(b"9.00.1399.06", v))) for v in versions)
        for response in frames:
            # Invalid UTF-8 headers are exercised independently below.
            response.decode("utf-8")
            with self.subTest(response=response):
                self.assert_observation(self.run_fixture(response), received=len(response))

    def test_one_reply_no_retries(self):
        invalid = b"\x04\x00\x00"
        self.assert_observation(self.run_fixture([invalid, frame(record())]), received=len(invalid))
        self.assert_observation(self.run_fixture(None), code="transport_error")

    def test_wire_limit_and_utf8_conversion(self):
        def padded_reply(size):
            padding = b"a" * (size - len(record(PIPE)))
            return frame(record(PIPE + padding))

        valid = padded_reply(127)
        self.assert_observation(self.run_fixture(valid), "9.00.1399.06", received=len(valid))
        invalid_utf8 = padded_reply(128)
        self.assertEqual(invalid_utf8[:3], b"\x05\x80\x00")
        self.assert_observation(self.run_fixture(invalid_utf8), code="transport_error")
        boundary = padded_reply(1024)
        self.assert_observation(self.run_fixture(boundary), "9.00.1399.06", received=len(boundary))
        for oversized in (padded_reply(1025), b"a" * 4097):
            oversized.decode("utf-8")
            with self.subTest(size=len(oversized)):
                self.assert_observation(self.run_fixture(oversized), code="transport_error")

    def test_dispatch_and_invalid_arguments_zero_wire(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for opts, args in (
            ((), strict),
            (("--service", "unknown"), strict),
            (("--service", "http"), strict),
            (("--service", "ms-sql-m", "--product", "other"), strict),
            ((), {"dispatch_mode": "disabled"}),
            (("--host", "localhost"), {}),
            (("--protocol", "tcp"), {}),
            (("--state", "closed"), {}),
        ):
            with self.subTest(opts=opts, args=args):
                self.run_fixture(expected="skipped", options=opts, args=args)
        for opts in (("--service", "ms-sql-m"), ("--product", "Microsoft SQL Server Browser")):
            data = self.run_fixture(options=opts, args=strict)
            self.assertEqual(data["assessment"]["outcome"], "observed")
        for args in (
            {"host": "test-private-host"}, {"port": 1434}, {"payload": "test-private-payload"},
            {"instance": "test-private-instance"}, {"timeout": 1}, {"dispatch_mode": "bogus"},
            {"skip_conflicting_product_at": 0}, {"ipv4_prefix_length": -1}, {"ipv4_prefix_length": 33},
            {"ipv4_prefix_length": True}, {"ipv4_prefix_length": 24.5}, {"ipv4_prefix_length": "24"},
            {"dispatch_mode": "disabled", "instance": "test-private-instance"},
        ):
            with self.subTest(args=args):
                self.run_fixture(expected="error", args=args)

    def test_non_unicast_guards_without_network(self):
        # Expose the rule only, so even an unexpected admission cannot send a packet.
        replacements = (
            ("0.0.0.0", ""), ("0.1.2.3", ""), ("255.255.255.255", ""), ("127.0.0.255", ""),
            ("224.0.0.1", ""), ("localhost", ""), ("::", ""), ("0:0:0:0:0:0:0:0", ""),
            ("ff02::1", ""), ("::ffff:127.0.0.1", ""), ("::ffff:7f00:1", ""),
            ("::127.0.0.1", ""), ("fe80::1", ""), ("127.000.0.1", ""),
            ("127.0.0.1", "224.0.0.1"), ("127.0.0.1", "::"),
        )
        source = SCRIPT.read_text()
        rule = """local module = ObservationCore.compose(MODULE_SPEC)
return {
  api_version = 1,
  action = function(target, args)
    target.host, target.ip, target.tls = args.host, args.ip, args.tls
    return { verdict = "unknown", data = { permitted = module.rule(target, {ipv4_prefix_length = args.prefix}) } }
  end,
}"""
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / SCRIPT.name
            script.write_text(source.replace("return ObservationCore.compose(MODULE_SPEC)", rule))
            cases = [{"host": host, "ip": ip} for host, ip in replacements]
            cases.append({"host": "127.0.0.1", "ip": "", "tls": True})
            cases.extend([
                {"host": "192.0.2.127"},
                {"host": "192.0.2.127", "prefix": 25},
                {"host": "192.0.2.127", "prefix": 24, "permitted": True},
                {"host": "192.0.2.255", "prefix": 23, "permitted": True},
                {"host": "192.0.3.255", "prefix": 23},
                {"host": "192.0.2.3", "prefix": 30},
                {"host": "192.0.2.3", "prefix": 31, "permitted": True},
                {"host": "255.255.255.255", "prefix": 32},
                {"host": "192.0.2.0", "prefix": 24},
            ])
            for candidate in cases:
                with self.subTest(candidate=candidate):
                    row, = self.decode(invoke(
                        script, "--host", "127.0.0.1", "--port", "1434", "--protocol", "udp",
                        "--args", json.dumps(candidate),
                    ))
                    self.assertEqual(row["status"], "completed", row)
                    self.assertIs(row["output"]["data"]["permitted"], candidate.get("permitted", False))

    def test_fixed_accessor_and_budget(self):
        source = SCRIPT.read_text()
        marker = "local reply = ctx.sql_browser_default_instance()"
        self.assertIn(marker, source)
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / SCRIPT.name
            script.write_text(source.replace(marker, 'local reply = ctx.sql_browser_default_instance("x")'))
            self.run_fixture(script=script, expected="error")

            script.write_text(source.replace(marker, "ctx.sql_browser_default_instance()\n  " + marker))
            data = self.run_fixture(script=script)
            self.assertEqual(data["reason"]["code"], "request_budget_exceeded")
            self.assertEqual(data["io"]["requests_succeeded"], 1)
            self.assertEqual(data["io"]["requests_attempted"], 1)

    def test_confidence_is_per_endpoint(self):
        with ExitStack() as stack:
            rows = []
            fixtures = []
            for confidence, product in (
                (0.84, "Other Product"), (0.8, "Other Product"), (0.79, "Other Product"),
                (0, "Other Product"), (0.99, "Microsoft SQL Server Browser"), (1, "unknown"),
            ):
                fixture = Loopback(stack)
                fixture.replies = [fixture.standard_reply]
                fixtures.append(fixture)
                rows.append({"host": fixture.host, "port": fixture.port, "protocol": "udp",
                             "confidence": confidence, "product": product})
            directory = stack.enter_context(tempfile.TemporaryDirectory())
            facts = Path(directory) / "endpoints.jsonl"
            facts.write_text("".join(json.dumps(row) + "\n" for row in rows))
            proc = invoke(SCRIPT, "--facts-jsonl", str(facts), "--timeout", "1s",
                          "--args", '{"skip_conflicting_product_at":0.8}')
        results = {row["target"]["port"]: row for row in self.decode(proc)}
        self.assertEqual(len(results), len(rows))
        matching = results[fixtures[-2].port]["output"]["data"]["identity"]["supplied"]
        has_confidence = "confidence" in matching
        if EXPECT_CONFIDENCE is not None:
            self.assertEqual(has_confidence, EXPECT_CONFIDENCE == "1")
        for i, (fixture, target) in enumerate(zip(fixtures, rows)):
            row = results[fixture.port]
            skip = has_confidence and i < 2
            self.assertEqual(row["status"], "skipped" if skip else "completed", row)
            self.assertEqual(fixture.requests, [] if skip else [REQUEST])
            if not skip:
                data = row["output"]["data"]
                self.assert_observation(data, "9.00.1399.06", received=len(fixture.standard_reply))
                expected_confidence = target["confidence"] if has_confidence else 0
                self.assertEqual(data["identity"]["supplied"].get("confidence", 0), expected_confidence)

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            subprocess.run(
                ["python3", str(SCRIBE / "authoring" / "compose.py"), "--spec",
                 str(HERE / "ms-sql-info.spec.lua"), "--output", str(output), "--check-with", CLI],
                check=True, capture_output=True, timeout=10,
            )
            self.assertEqual(output.read_bytes(), SCRIPT.read_bytes())
        listing = invoke(SCRIPT, "--list-modules")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        row, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["udp"]})
        self.assertEqual(row["warnings"], [])


if __name__ == "__main__":
    unittest.main()
