#!/usr/bin/env python3
"""Loopback tests for dns-service-discovery.lua."""
import argparse, json, select, socket, struct, subprocess, sys, unittest
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Thread

HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "dns-service-discovery.lua"
CLI = str(SCRIBE.parent.parent / "scribe-cli")
CANARY = "fixture-private-canary-7f243b"
QNAME = "_services._dns-sd._udp.local"
QUERY = bytes.fromhex("000101000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c0001")

def enc(name):
    out = b""
    for label in name.split(".") if name else []:
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"

def rr(owner, rtype, rdata, rclass=0x8001):
    return enc(owner) + struct.pack(">HHIH", rtype, rclass, 0, len(rdata)) + rdata

def packet(answers=(), authorities=(), additionals=(), flags=0x8000, ident=1, qd=1):
    hdr = struct.pack(">HHHHHH", ident, flags, qd, len(answers), len(authorities), len(additionals))
    q = enc(QNAME) + struct.pack(">HH", 12, 1) if qd else b""
    return hdr + q + b"".join(answers) + b"".join(authorities) + b"".join(additionals)

def good():
    answers = [
        rr(QNAME, 12, enc("_http._tcp.local")),
        rr(QNAME, 12, enc("_http._tcp.local")),
        rr(QNAME, 12, enc("_ssh._tcp.local")),
        rr(QNAME, 12, enc("_ipp._udp.local")),
        rr(QNAME, 12, enc("badtoken.local")),
        rr("_other._tcp.local", 12, enc("_ignored._tcp.local")),
    ]
    extra = [
        rr(f"{CANARY}._http._tcp.local", 33, struct.pack(">HHH", 0, 0, 631) + enc(f"{CANARY}.local")),
        rr(f"{CANARY}._http._tcp.local", 16, bytes([len(CANARY)]) + CANARY.encode()),
        rr(f"{CANARY}.local", 1, bytes([10, 0, 0, 99])),
    ]
    return packet(answers, additionals=extra)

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

class DnsSdTest(unittest.TestCase):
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

    def test_observed_sorted_and_privacy(self):
        row, req = self.run_case(lambda p, n: good())
        self.assertEqual(req, [QUERY])
        self.check(row, "observed", {"service_type_count": 3, "service_types": ["_http._tcp", "_ipp._udp", "_ssh._tcp"]})
        overlong = packet([
            rr(QNAME, 12, enc("_http._tcp.local")),
            rr(QNAME, 12, enc("_" + ("a" * 30) + "._tcp.local")),
        ])
        row, _ = self.run_case(lambda p, n: overlong)
        self.check(row, "observed", {"service_type_count": 1, "service_types": ["_http._tcp"]})

    def test_compressed_owner_and_target(self):
        # Owner is a pointer to the question name (offset 12); target uses a
        # pointer to the "local" label of the question name.
        local_off = 12 + enc(QNAME).index(b"\x05local")
        rdata = enc("_printer._tcp")[:-1] + struct.pack(">H", 0xC000 | local_off)
        answer = struct.pack(">H", 0xC00C) + struct.pack(">HHIH", 12, 1, 0, len(rdata)) + rdata
        reply = struct.pack(">HHHHHH", 1, 0x8000, 1, 1, 0, 0) + enc(QNAME) + struct.pack(">HH", 12, 1) + answer
        row, _ = self.run_case(lambda p, n: reply)
        self.check(row, "observed", {"service_type_count": 1, "service_types": ["_printer._tcp"]})

    def test_no_ptr_and_header_rejections(self):
        cases = [
            (packet([rr(QNAME, 1, bytes([10,0,0,1]))]), "no_ptr_answers"),
            (packet([rr(QNAME, 12, enc("_http._tcp.local"))], flags=0x8200), "response_incomplete"),
            (packet([rr(QNAME, 12, enc("_http._tcp.local"))], flags=0x8003), "invalid_response"),
            (packet([rr(QNAME, 12, enc("_http._tcp.local"))], ident=2), "invalid_response"),
            (good()[:-1], "invalid_response"),
            (good() + b"\0", "invalid_response"),
            (b"\x00" * 11, "invalid_response"),
            (b"not-dns-at-all!!", "invalid_response"),
        ]
        for reply, code in cases:
            with self.subTest(code=code, reply=reply[:20]):
                row, req = self.run_case(lambda p, n, r=reply: r)
                self.assertEqual(req, [QUERY]); self.check(row, code)

    def test_pointer_cycle_rejected(self):
        # Answer owner points to itself.
        q = enc(QNAME) + struct.pack(">HH", 12, 1)
        off = 12 + len(q)
        answer = struct.pack(">H", 0xC000 | off) + struct.pack(">HHIH", 12, 1, 0, 2) + b"\xc0\x0c"
        reply = struct.pack(">HHHHHH", 1, 0x8000, 1, 1, 0, 0) + q + answer
        row, _ = self.run_case(lambda p, n: reply)
        self.check(row, "invalid_response")

    def test_timeout_is_transport_error(self):
        # A closed loopback port returns an exchange failure promptly; a
        # silent listener would consume the whole CLI deadline instead.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        proc = invoke("--host", "127.0.0.1", "--port", str(port), "--protocol", "udp",
                      "--state", "open", "--timeout", "1s", "--args", "{}", "--script", str(SCRIPT))
        self.check(self.decode(proc), "transport_error")

    def test_guards(self):
        row, req = self.run_case(lambda p, n: good(), options=("--tls",))
        self.assertEqual(req, []); self.check(row, "tls_forbidden")
        row, req = self.run_case(lambda p, n: good(), args={"unexpected": 1})
        self.assertEqual(req, []); self.check(row, "invalid_args")
        # Multicast host must not be contacted: invoke directly, expect inconclusive guard.
        proc = invoke("--host", "224.0.0.1", "--port", "5353", "--protocol", "udp", "--state", "open",
                      "--timeout", "1s", "--args", "{}", "--script", str(SCRIPT))
        row = self.decode(proc); self.check(row, "unicast_ip_required")

    def test_ipv6_loopback(self):
        try:
            row, req = self.run_case(lambda p, n: good(), host="::1")
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        self.assertEqual(req, [QUERY])
        self.check(row, "observed", {"service_type_count": 3, "service_types": ["_http._tcp", "_ipp._udp", "_ssh._tcp"]})

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", default=CLI)
    options, rest = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *rest])
