#!/usr/bin/env python3
"""Loopback tests for lexmark-config.lua."""
import argparse, json, select, socket, struct, subprocess, sys, unittest
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Thread

HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "lexmark-config.lua"
CLI = str(SCRIBE.parent.parent / "scribe-cli")
CANARY = "fixture-private-canary-7f243b"
QUERY = bytes.fromhex("00010100000100000000000000000c0001")

def enc(name):
    out = b""
    for label in name.split(".") if name else []:
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"

def rr(owner, rtype, rdata, rclass=0x8001):
    return enc(owner) + struct.pack(">HHIH", rtype, rclass, 0, len(rdata)) + rdata

def txt_rdata(strings):
    return b"".join(bytes([len(s)]) + s.encode() for s in strings)

def packet(answers=(), authorities=(), additionals=(), flags=0x8000, ident=1, qd=1):
    hdr = struct.pack(">HHHHHH", ident, flags, qd, len(answers), len(authorities), len(additionals))
    q = enc("") + struct.pack(">HH", 12, 1) if qd else b""
    return hdr + q + b"".join(answers) + b"".join(authorities) + b"".join(additionals)

def good(vidpid=True):
    strings = [f"IPADDRESS: 10.0.0.99 {CANARY}", "PASSWORDSET: FALSE", f"MACUAA: {CANARY}"]
    if vidpid:
        strings.append(f"PRINTERVIDPID: 1 {CANARY}")
    return packet([rr("", 16, txt_rdata(strings))])

@contextmanager
def loopback(handler, host="127.0.0.1"):
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.bind((host, 0))
        requests, errors, done = [], [], Event()
        def serve():
            try:
                while True:
                    ready, _, _ = select.select([udp], [], [], 0.01)
                    if ready:
                        pkt, peer = udp.recvfrom(65535)
                        requests.append(pkt)
                        reply = handler(pkt, len(requests))
                        if reply is not None:
                            udp.sendto(reply, peer)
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
    return subprocess.run([CLI, "--dialect", "sirius", *options], capture_output=True, text=True, timeout=15)

class LexmarkTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        out = proc.stdout + proc.stderr
        self.assertNotIn(CANARY, out)
        self.assertEqual(proc.returncode, int(status == "error"), out)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings")); self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def run_case(self, handler, host="127.0.0.1", args=None, options=(), status="completed", protocol="udp"):
        with loopback(handler, host) as (port, requests):
            proc = invoke("--host", host, "--port", str(port), "--protocol", protocol,
                          "--state", "open", "--timeout", "1s", "--args", json.dumps(args or {}),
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

    def test_observed_with_vidpid_and_privacy(self):
        row, req = self.run_case(lambda p, n: good(True))
        self.assertEqual(req, [QUERY])
        self.check(row, "observed", {"txt_record_count": 4, "printer_vidpid_present": True})

    def test_observed_without_vidpid_empty_strings_skipped(self):
        reply = packet([rr("", 16, txt_rdata(["", f"MODEL: {CANARY}", ""]))])
        row, _ = self.run_case(lambda p, n: reply)
        self.check(row, "observed", {"txt_record_count": 1, "printer_vidpid_present": False})

    def test_no_txt_referral_and_headers(self):
        referral = packet([], authorities=[rr("", 2, enc(f"ns.{CANARY}.local"))])
        cases = [
            (packet([rr("", 1, bytes([10,0,0,1]))]), "no_txt_answers"),
            (packet([]), "no_txt_answers"),
            (referral, "unexpected_referral"),
            (good(), "observed"),  # placeholder replaced below for header cases
        ]
        for reply, code in cases[:3]:
            with self.subTest(code=code):
                row, req = self.run_case(lambda p, n, r=reply: r)
                self.assertEqual(req, [QUERY]); self.check(row, code)
        for reply, code in [
            (packet([rr("", 16, txt_rdata(["x"]))], flags=0x8200), "response_incomplete"),
            (packet([rr("", 16, txt_rdata(["x"]))], ident=9), "invalid_response"),
            (packet([rr("", 16, b"\x05abc")]), "invalid_response"),
            (good()[:-1], "invalid_response"),
            (good() + b"\0", "invalid_response"),
        ]:
            with self.subTest(code=code):
                row, _ = self.run_case(lambda p, n, r=reply: r)
                self.check(row, code)

    def test_timeout_and_guards(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        proc = invoke("--host", "127.0.0.1", "--port", str(port), "--protocol", "udp",
                      "--state", "open", "--timeout", "1s", "--args", "{}", "--script", str(SCRIPT))
        self.check(self.decode(proc), "transport_error")
        row, req = self.run_case(lambda p, n: good(), options=("--tls",))
        self.assertEqual(req, []); self.check(row, "tls_forbidden")
        row, req = self.run_case(lambda p, n: good(), args={"x": 1})
        self.assertEqual(req, []); self.check(row, "invalid_args")
        proc = invoke("--host", "224.0.0.1", "--port", "9100", "--protocol", "udp", "--state", "open",
                      "--timeout", "1s", "--args", "{}", "--script", str(SCRIPT))
        self.check(self.decode(proc), "unicast_ip_required")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", default=CLI)
    options, rest = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *rest])
