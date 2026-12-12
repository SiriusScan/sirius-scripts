#!/usr/bin/env python3
"""Verify the native DB2 DAS observation with loopback and in-memory fixtures."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "db2-das-info.lua"
NSE = SCRIBE.parent / "nse" / "db2-das-info.nse"
CLI = str(SCRIBE.parent.parent / "scribe-cli")
FINAL_LINE = "return { api_version = 1, action = action }"

# Requests transcribed from nse/db2-das-info.nse transaction blocks 1-5.
TX = [bytes.fromhex(h) for h in (
    "00000000444232444153202020202020010400000010397a00050000000000000000000002"
    "0d0000000000000d0000000c0000004a00",
    "00000000444232444153202020202020010400000010397a00050000000000000000000005"
    "2c0000000000002c0000000c0000000859e71f4b79f0907285e08f3e384538e3e512c43be97de2"
    "f5f078cc816f875f91",
    "00000000444232444153202020202020010400000010397a0005000000000000000000000a"
    "5d0000000000000d0000000c0000004a01000000100000000c0000004cffffffff000000200000"
    "000c00000004000004b86462326461734b6e6f776e4473637600000000200000000c0000000400"
    "0004b86462324b6e6f776e4473637653727600",
    "00000000444232444153202020202020010400000010397a00050000000000000000000006"
    "ca0000000000000d0000000c0000004a01000000200000000c0000000800000000000003480000"
    "00004afb429000002493000000100000000c0000004cffffffff000000100000000c0000004cff"
    "ffffff000000200000000c00000004000004b86462324b6e6f776e447363765372760000000020"
    "0000000c00000004000004b86462326461734b6e6f776e44736376000000000c0000000c000000"
    "04000000100000000c0000004cffffffff000000100000000c0000004cffffffff000000110000"
    "000c00000004000004b800",
    "00000000444232444153202020202020010400000010397a00050000000000000000000006"
    "a4000000000000200000000c00000004000004b86462326461734b6e6f776e44736376000000"
    "00200000000c00000004000004b86462324b6e6f776e4473637653727600000000100000000c"
    "0000004c00000000000000100000000c0000004c00000001000000100000000c0000004c0000"
    "00000000000c0000000c00000008000000100000000c0000004c00000001000000180000000c"
    "000000080000000c0000000c00000018",
)]

PROFILE = (
    ";DB2 Server Database Access Profile\r\n"
    "[File_Description]\r\n"
    "Application=DB2/LINUX 9.7.0\r\n"
    "Platform=18\r\n"
    "File_Content=DB2 Server Definitions\r\n"
    "DB2System=FIXTURE-PRIVATE-SYSTEM\r\n"
    "ServerType=DB2LINUX\r\n"
    "\r\n"
    "[adminst>fixtureprivateadm]\r\n"
    "Authentication=SERVER\r\n"
    "HostName=fixture-private-host\r\n"
    "PortNumber=523\r\n"
    "IpAddress=192.168.77.5\r\n"
    "\r\n"
    "[inst>fixtureprivateinst]\r\n"
    "ServiceName=db2c_fixtureprivate\r\n"
    "\r\n"
    "[db>fixtureprivateinst:PRIVDB]\r\n"
    "Drive=/home/fixture-private-dir\r\n"
)
SECRETS = ("FIXTURE-PRIVATE", "fixture-private", "fixtureprivate", "192.168.77",
           "PRIVDB", "Authentication", "db2c_", "File_Content", "DB2/LINUX")


def das(data, *, little=True, declared=None, magic=b"\x00\x00\x00\x00DB2DAS"):
    """Build a DB2DAS reply with a 41-byte header and data_len at offset 38."""
    head = bytearray(TX[0][:37])
    head[0:10] = magic
    head[22:24] = b"9z" if little else b"zz"
    length = len(data) if declared is None else declared
    return bytes(head) + struct.pack("<I" if little else ">I", length) + data


def profile_data(version=b"SQL09074", profile=PROFILE.encode(), *, info_len=None,
                 prefix_len=36, pad_after=b"", nul=True):
    data = bytearray(96)
    data += version + (b"\x00" if nul else b"")
    data += b"\x00" * (157 - len(data))
    info = b"\x11" * prefix_len + profile
    data += struct.pack(">H", (len(info) if info_len is None else info_len) + 4)
    return bytes(data) + info + pad_after


def ack(i):
    return das(b"\x00\x00\x00\x10" + bytes([i]) * 12)


@contextmanager
def loopback(replies):
    """Serve one DB2 DAS session; replies maps reply index (1,2,3,5) to bytes,
    or None to close the connection at that point."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    received = []
    errors = []

    def read_exact(conn, n):
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def serve():
        try:
            conn, _ = listener.accept()
        except (OSError, socket.timeout):
            return
        with conn:
            conn.settimeout(10)
            try:
                for index, sizes in ((1, [0]), (2, [1]), (3, [2]), (5, [3, 4])):
                    for size_index in sizes:
                        request = read_exact(conn, len(TX[size_index]))
                        if not request:
                            return
                        received.append(request)
                    reply = replies.get(index)
                    if reply is None:
                        return
                    conn.sendall(reply)
            except OSError as error:
                errors.append(error)

    worker = Thread(target=serve)
    worker.start()
    try:
        yield listener.getsockname()[1], received
    finally:
        try:
            socket.create_connection(listener.getsockname(), timeout=1).close()
        except OSError:
            pass
        worker.join()
        listener.close()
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


def fake_source(result_lua):
    prefix = ("local seen\nlocal sirius = { call = function(capability, plan, opts)\n"
              "  seen = { capability, #plan, plan[4][2], opts.encoding }\n"
              "  return " + result_lua + "\nend }\n").encode()
    wrapper = b"""return {
  api_version = 1,
  action = function(target, args)
    local output = action(target, args)
    return { verdict = "unknown", data = {
      seen = seen and table.concat({ tostring(seen[1]), tostring(seen[2]),
        tostring(seen[3]), tostring(seen[4]) }, ",") or "",
      code = output.data.reason.code } }
  end,
}"""
    source = SCRIPT.read_bytes()
    assert source.count(FINAL_LINE.encode()) == 1
    return prefix + source.replace(FINAL_LINE.encode(), wrapper)


class Db2DasInfoTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(status == "error"), output)
        row, = map(json.loads, proc.stdout.splitlines())
        output = json.dumps({k: v for k, v in row.items() if k != "script_sha256"}) + proc.stderr
        for secret in SECRETS:
            self.assertNotIn(secret, output)
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def session(self, final, *, acks=None, options=(), args=None):
        replies = {1: ack(1), 2: ack(2), 3: ack(3), 5: final}
        replies.update(acks or {})
        with loopback(replies) as (port, received):
            proc = invoke("--host", "127.0.0.1", "--port", str(port), "--protocol", "tcp",
                          "--state", "open", "--timeout", "3s",
                          "--args", json.dumps(args or {}), *options)
        return self.decode(proc)["output"]["data"], received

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

    def test_requests_match_nse_source(self):
        # Re-derive the five payloads from the NSE source text and compare.
        text = NSE.read_text()
        blocks = text.split("action = function(host, port)", 1)[1]
        datas, current = [], None
        for line in blocks.splitlines():
            line = line.strip()
            if line.startswith("data =") or line.startswith("local data ="):
                current = []
            if current is not None and '"' in line:
                current.append(line[line.index('"') + 1:line.rindex('"')])
            if line.startswith("db2packet = create_das_packet(") \
                    or line.startswith("local db2packet = create_das_packet("):
                magic = int(line.split("(")[1].split(",")[0], 16)
                raw = bytes.fromhex("".join(current).replace("\\x", ""))
                datas.append((magic, raw))
                current = None
        self.assertEqual(len(datas), 5)
        header = bytes.fromhex("00000000444232444153202020202020"
                               "010400000010397a0005000000000000" "00000000")
        for (magic, raw), tx in zip(datas, TX):
            built = header + struct.pack("<BH", magic, len(raw)) + b"\x00\x00" + raw
            self.assertEqual(built, tx)
        source = SCRIPT.read_text()
        for i, tx in enumerate(TX, 1):
            literal = source.split(f"local TX{i}_HEX = ", 1)[1].split("\nlocal ", 1)[0]
            joined = "".join(part.split('"')[1] for part in literal.split("..") if '"' in part)
            self.assertEqual(bytes.fromhex(joined), tx, f"TX{i}")

    def test_observed_profile_and_wire(self):
        data, received = self.session(das(profile_data()))
        self.assert_data(data, {"das_profile_observed": True, "release": "9.07.4",
                                "platform": "DB2LINUX", "platform_code": 18})
        self.assertEqual(received, TX)

    def test_release_formatting(self):
        for version, release in ((b"SQL09074", "9.07.4"), (b"SQL10010", "10.01.0"),
                                 (b"SQL11058", "11.05.8"), (b"SQL00000", "0.00.0"),
                                 (b"SQL09050123", "9.05.0123")):
            with self.subTest(version=version):
                data, _ = self.session(das(profile_data(version)))
                self.assertEqual(data["assessment"]["observations"]["release"], release)

    def test_big_endian_header(self):
        data, _ = self.session(das(profile_data(), little=False),
                               acks={1: das(b"\x00" * 16, little=False)})
        self.assertEqual(data["assessment"]["observations"]["release"], "9.07.4")

    def test_optional_platform_fields(self):
        cases = [
            ("ServerType=DB2NT\r\nPlatform=5", {"platform": "DB2NT", "platform_code": 5}),
            ("ServerType=DB2_AIX64;x\r\n", {"platform": "DB2_AIX64"}),
            ("ServerType=db2linux\r\nPlatform=70000\r\n", {}),
            ("ServerType=DB2\r\nPlatform=18x\r\n", {}),
            ("ServerType=DB2" + "X" * 30 + "\r\nPlatform=65535\r\n", {"platform_code": 65535}),
            ("ServerType=DB2" + "X" * 29 + "\r\nPlatform=0\r\n",
             {"platform": "DB2" + "X" * 29, "platform_code": 0}),
            ("XServerType=DB2LINUX\r\nXPlatform=18\r\n", {}),
            ("", {}),
        ]
        for profile, extra in cases:
            with self.subTest(profile=profile):
                data, _ = self.session(das(profile_data(profile=profile.encode())))
                self.assert_data(data, {"das_profile_observed": True, "release": "9.07.4",
                                        **extra})

    def test_invalid_profiles(self):
        cases = {
            "bad_prefix": profile_data(b"DSN09074"),
            "short_fixpack": profile_data(b"SQL0907"),
            "alpha_fixpack": profile_data(b"SQL0907a"),
            "suffix": profile_data(b"SQL09074 "),
            "empty_version": profile_data(b""),
            "long_fixpack": profile_data(b"SQL0907" + b"1" * 17),
            "no_nul": profile_data(b"SQL09074" + b"9" * 53, nul=False),
            "short_data": profile_data()[:158],
            "info_len_small": profile_data(info_len=35, prefix_len=35, profile=b""),
            "info_len_raw_small": profile_data()[:157] + b"\x00\x02" + profile_data()[159:],
            "info_overrun": profile_data(info_len=len(PROFILE) + 37),
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                result, _ = self.session(das(data))
                self.assert_data(result, reason="invalid_response")
        result, _ = self.session(das(profile_data(info_len=36, prefix_len=36, profile=b"")))
        self.assert_data(result, {"das_profile_observed": True, "release": "9.07.4"})
        # Trailing bytes after the declared info section are tolerated.
        result, _ = self.session(das(profile_data(pad_after=b"\x00" * 7)))
        self.assertEqual(result["assessment"]["outcome"], "observed")

    def test_framing(self):
        good = das(profile_data())
        cases = [
            ({5: good[:-1]}, "response_incomplete"),
            ({5: good[:30]}, "response_incomplete"),
            ({5: good[:5]}, "response_incomplete"),
            ({5: das(profile_data(), declared=len(profile_data()) + 1)}, "response_incomplete"),
            ({5: das(profile_data(), declared=0xFFFFFFFF)}, "response_incomplete"),
            ({5: good + b"\x00"}, "invalid_response"),
            ({5: das(profile_data(), declared=len(profile_data()) - 1)}, "invalid_response"),
            ({5: das(profile_data(), magic=b"\x00\x00\x00\x00DB2DAX")}, "not_db2das"),
            ({5: b"HTTP/1.0 400 Bad Request\r\n\r\n"}, "not_db2das"),
            ({1: ack(1) + b"x"}, "invalid_response"),
            ({2: ack(2)[:-1]}, "response_incomplete"),
            ({3: b"\x01" + ack(3)[1:]}, "not_db2das"),
            ({5: None}, "response_incomplete"),
        ]
        for replies, reason in cases:
            with self.subTest(replies={k: (v or b"")[:12] for k, v in replies.items()},
                              reason=reason):
                final = replies.pop(5, good)
                data, _ = self.session(final, acks=replies)
                self.assert_data(data, reason=reason)

    def test_guards_and_transport(self):
        with loopback({}) as (port, received):
            for args in ({"x": 1}, {"port": 523}):
                proc = invoke("--host", "127.0.0.1", "--port", str(port), "--protocol", "tcp",
                              "--state", "open", "--args", json.dumps(args))
                self.assert_data(self.decode(proc)["output"]["data"], reason="invalid_args")
            proc = invoke("--host", "127.0.0.1", "--port", str(port), "--protocol", "tcp",
                          "--state", "open", "--tls")
            self.assert_data(self.decode(proc)["output"]["data"], reason="tls_forbidden")
        self.assertEqual(received, [])
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        proc = invoke("--host", "127.0.0.1", "--port", str(port), "--protocol", "tcp",
                      "--state", "open", "--timeout", "3s")
        self.assert_data(self.decode(proc)["output"]["data"], reason="transport_error")

    def test_capability_shape_without_network(self):
        good = das(profile_data()).hex()
        ok = lambda h: "{ data_hex = %s, eof = false }" % json.dumps(h)
        cases = [
            ("{ replies = { %s, %s, %s, %s, %s } }" % (ok(ack(1).hex()), ok(ack(2).hex()),
                                                     ok(ack(3).hex()), ok(""), ok(good)),
             "observed"),
            ("{ replies = { %s, %s, %s, %s, %s } }" % (ok(""), ok(""), ok(""), ok(""),
                                                     ok(good.upper())), "observed"),
            ("{ replies = { %s, %s, %s, %s } }" % (ok(""), ok(""), ok(""), ok(good)),
             "invalid_response"),
            ("{ replies = { %s, %s, %s, %s, %s } }" % (ok(""), ok(""), ok(""), ok(""),
                                                     ok(good[:-1])), "invalid_response"),
            ("{ replies = { %s, %s, %s, %s, %s } }" % (ok("zz"), ok(""), ok(""), ok(""),
                                                     ok(good)), "invalid_response"),
            ("{ replies = { %s, %s, %s, %s, %s } }" % (ok(""), ok(""), ok(""), ok(""), ok("")),
             "response_incomplete"),
            ("{ replies = { 1, 2, 3, 4, 5 } }", "invalid_response"),
            ("nil", "invalid_response"),
            ("error('refused')", "transport_error"),
        ]
        for result, code in cases:
            with self.subTest(result=result[:60], code=code):
                proc = invoke("--host", "127.0.0.1", "--protocol", "tcp", "--port", "523",
                              source=fake_source(result))
                data = self.decode(proc)["output"]["data"]
                self.assertEqual(data, {"seen": "tcp.exchange,5,0,hex", "code": code})

    def test_cli_metadata(self):
        checked = invoke("--check")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        listing = invoke("--list-modules")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        row, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["tcp"]})
        self.assertEqual(row["warnings"], [])
        self.assertTrue(SCRIPT.read_text().startswith(
            "-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT\n"
            '-- scribe: {"match":{"protocols":["tcp"]}}\n'))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", default=CLI)
    options, unittest_args = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *unittest_args])
