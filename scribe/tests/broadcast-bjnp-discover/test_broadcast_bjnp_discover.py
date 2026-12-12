#!/usr/bin/env python3
"""Loopback tests for broadcast-bjnp-discover.lua (directed unicast scope)."""
import argparse, json, select, socket, struct, subprocess, sys, unittest
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Thread

HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "broadcast-bjnp-discover.lua"
CLI = str(SCRIBE.parent.parent / "scribe-cli")
CANARY = "fixture-private-canary-7f243b"
PRINTER_Q = bytes.fromhex("424a4e50013000000001000000000000")
SCANNER_Q = bytes.fromhex("424a4e5002300000000100000000000400000000")

def reply(type_, payload, code=0x30, seq=1, session=0, hdr_len=None, inner_len=None):
    body = payload.encode()
    inner = (2 + len(body)) if inner_len is None else inner_len
    total = 16 + inner
    hdr = total - 16 if hdr_len is None else hdr_len
    return b"BJNP" + bytes([type_, code]) + struct.pack(">IHI", seq, session, hdr) + struct.pack(">H", inner) + body

def printer_reply():
    return reply(0x81, f"MFG:Canon{CANARY};MDL:MG{CANARY};DES:Desc {CANARY};VER:1.050;CMD:BJL,{CANARY}")

def scanner_reply():
    # VER is not a known scanner key and must not be counted.
    return reply(0x82, f"MFG:Canon{CANARY};MDL:MG{CANARY};DES:Desc;VER:9.9;CMD:MP,{CANARY}")

@contextmanager
def loopback(handler, host="127.0.0.1", port=0):
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.bind((host, port))
        requests, errors, done = [], [], Event()
        def serve():
            try:
                while True:
                    ready, _, _ = select.select([udp], [], [], 0.01)
                    if ready:
                        pkt, peer = udp.recvfrom(65535)
                        requests.append(pkt)
                        r = handler(pkt, len(requests))
                        if r is not None:
                            udp.sendto(r, peer)
                    elif done.is_set():
                        return
            except OSError as e:
                errors.append(e)
        w = Thread(target=serve); w.start()
        try:
            yield udp.getsockname()[1], requests
        finally:
            done.set(); w.join()
            if errors: raise errors[0]

def invoke(*options):
    return subprocess.run([CLI, "--dialect", "sirius", *options], capture_output=True, text=True, timeout=20)

class BjnpTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        out = proc.stdout + proc.stderr
        self.assertNotIn(CANARY, out)
        self.assertEqual(proc.returncode, int(status == "error"), out)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings")); self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def run_case(self, handler, host="127.0.0.1", port=0, args=None, options=(), status="completed", protocol="udp", timeout="1s"):
        with loopback(handler, host, port) as (actual, requests):
            proc = invoke("--host", host, "--port", str(actual), "--protocol", protocol,
                          "--state", "open", "--timeout", timeout, "--args", json.dumps(args or {}),
                          "--script", str(SCRIPT), *options)
        return self.decode(proc, status), requests

    def check(self, row, code, observations=None):
        data = row["output"]["data"]; a = data["assessment"]
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(a["verdict"], "unknown")
        self.assertEqual(a["outcome"], "observed" if observations else "inconclusive")
        self.assertEqual(a["confidence"], "high" if observations else "none")
        if observations is None: self.assertNotIn("observations", a)
        else: self.assertEqual(a["observations"], observations)
        self.assertEqual(data["reason"], {"status": "unknown", "code": code, "detail": a["summary"]})

    def test_check_and_metadata(self):
        for flag in ("--check", "--list-modules"):
            proc = invoke(flag, "--script", str(SCRIPT))
            self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = invoke("--list-modules", "--script", str(SCRIPT))
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["udp"]}); self.assertEqual(row["warnings"], [])

    def test_printer_on_generic_port(self):
        row, req = self.run_case(lambda p, n: printer_reply() if p == PRINTER_Q else None)
        self.assertEqual(req, [PRINTER_Q])
        self.check(row, "observed", {"bjnp_identity_attribute_count": 5, "device_class": "printer"})

    def test_scanner_fallback_after_no_printer_reply(self):
        def handler(p, n):
            return scanner_reply() if p == SCANNER_Q else b""
        row, req = self.run_case(handler)
        self.assertEqual(req, [PRINTER_Q, SCANNER_Q])
        self.check(row, "observed", {"bjnp_identity_attribute_count": 4, "device_class": "scanner"})

    def test_scanner_fallback_after_invalid_printer_reply(self):
        def handler(p, n):
            return b"garbage-reply!!" if p == PRINTER_Q else scanner_reply()
        row, req = self.run_case(handler)
        self.assertEqual(req, [PRINTER_Q, SCANNER_Q])
        self.check(row, "observed", {"bjnp_identity_attribute_count": 4, "device_class": "scanner"})

    def test_invalid_preserved_when_scanner_times_out(self):
        row, req = self.run_case(lambda p, n: b"garbage-reply!!" if p == PRINTER_Q else b"")
        self.assertEqual(req, [PRINTER_Q, SCANNER_Q])
        self.check(row, "invalid_response")

    def test_both_timeout_transport_error(self):
        row, req = self.run_case(lambda p, n: b"")
        self.assertEqual(req, [PRINTER_Q, SCANNER_Q])
        self.check(row, "transport_error")

    def test_real_silence_timeout_transport_error(self):
        row, req = self.run_case(lambda p, n: None, timeout="12s")
        self.assertEqual(req, [PRINTER_Q, SCANNER_Q])
        self.check(row, "transport_error")

    def test_malformed_replies(self):
        bad = [
            reply(0x01, "MFG:X"),
            reply(0x02, "MFG:X"),
            reply(0x81, "MFG:X", code=0x31),
            reply(0x81, "MFG:X", seq=2), reply(0x81, "MFG:X", session=1),
            reply(0x81, "MFG:X", hdr_len=999), reply(0x81, "MFG:X", inner_len=999),
            reply(0x81, "UNKNOWN:X"), reply(0x81, "no-colon-here"),
            reply(0x81, "MFG:X")[:-1], b"BJNP", b"XXXX" + printer_reply()[4:],
        ]
        for payload in bad:
            with self.subTest(payload=payload[:24]):
                # On a generic port a malformed printer reply falls through to
                # scanner, which also gets the same malformed bytes handler.
                row, req = self.run_case(lambda p, n, r=payload: r)
                self.assertEqual(req, [PRINTER_Q, SCANNER_Q])
                self.check(row, "invalid_response")

    def test_port_dispatch(self):
        try:
            row, req = self.run_case(lambda p, n: printer_reply(), port=8611)
        except OSError:
            self.skipTest("port 8611 unavailable")
        self.assertEqual(req, [PRINTER_Q])
        self.check(row, "observed", {"bjnp_identity_attribute_count": 5, "device_class": "printer"})
        try:
            row, req = self.run_case(lambda p, n: scanner_reply(), port=8612)
        except OSError:
            self.skipTest("port 8612 unavailable")
        self.assertEqual(req, [SCANNER_Q])
        self.check(row, "observed", {"bjnp_identity_attribute_count": 4, "device_class": "scanner"})

    def test_guards(self):
        row, req = self.run_case(lambda p, n: printer_reply(), options=("--tls",))
        self.assertEqual(req, []); self.check(row, "tls_forbidden")
        row, req = self.run_case(lambda p, n: printer_reply(), args={"x": 1})
        self.assertEqual(req, []); self.check(row, "invalid_args")
        proc = invoke("--host", "224.0.0.1", "--port", "8611", "--protocol", "udp", "--state", "open",
                      "--timeout", "1s", "--args", "{}", "--script", str(SCRIPT))
        self.check(self.decode(proc), "unicast_ip_required")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", default=CLI)
    options, rest = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *rest])
