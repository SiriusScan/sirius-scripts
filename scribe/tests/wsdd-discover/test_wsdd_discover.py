#!/usr/bin/env python3
"""Verify the composed WS-Discovery module against local UDP fixtures."""

import argparse
import errno
import hashlib
import json
import select
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "wsdd-discover.lua"
SOAP = "http://www.w3.org/2003/05/soap-envelope"
WSA = ("http://schemas.xmlsoap.org/ws/2004/08/addressing", "http://www.w3.org/2005/08/addressing")
WSD = ("http://schemas.xmlsoap.org/ws/2005/04/discovery", "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01")
IDS = tuple(f"urn:uuid:00000000-0000-4000-8000-{n:012d}" for n in (1, 2))
RELATIONSHIPS = ("a:Reply", WSA[1] + "/reply")
# Pin the complete requests, including each namespace, correlation ID, and body.
WIRE = (
    (597, "3f57a0468668d604a28293e40891f59ba2cd6b189195ec11d604fc2df9620578"),
    (578, "d64835c79e7b87059b179305f68545bd005c47527fffda8253dbcff4cb8c22bb"),
)
CANARY = "private-wsdd-canary"
EPR = f"<a:EndpointReference><a:Address>urn:uuid:{CANARY}</a:Address></a:EndpointReference>"
TYPES = f"<d:Types>d:{CANARY} &amp; &#x41; &lt; &gt; &apos; &quot;</d:Types>"
SCOPES = f"<d:Scopes>urn:{CANARY}</d:Scopes>"
XADDRS = f"<d:XAddrs>http://{CANARY}.invalid/</d:XAddrs>"
EMPTY = "<d:ProbeMatch/>"


def reply(dialect=0, *, matches=EMPTY, relationship=None):
    relates_attrs = "" if relationship is None else f' RelationshipType="{relationship}"'
    return (
        f'<e:Envelope xmlns:e="{SOAP}" xmlns:a="{WSA[dialect]}" xmlns:d="{WSD[dialect]}">'
        f"<e:Header><a:Action>{WSD[dialect]}/ProbeMatches</a:Action>"
        f"<a:MessageID>urn:uuid:{CANARY}</a:MessageID>"
        f"<a:RelatesTo{relates_attrs}>{IDS[dialect]}</a:RelatesTo></e:Header>"
        f"<e:Body><d:ProbeMatches>{matches}</d:ProbeMatches></e:Body></e:Envelope>"
    ).encode()


def invoke(script=SCRIPT, *options, timeout=10):
    return subprocess.run(
        [CLI, "--dialect", "sirius", "--script", str(script), *options],
        capture_output=True, text=True, timeout=timeout,
    )


class Loopback:
    def __init__(self, udp, replies):
        self.udp = udp
        self.replies = replies
        self.wire = []
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.serve)
        self.thread.start()

    def serve(self):
        while True:
            ready, _, _ = select.select([self.udp], [], [], 0.01)
            if ready:
                packet, peer = self.udp.recvfrom(65535)
                self.wire.append((len(packet), hashlib.sha256(packet).hexdigest()))
                index = len(self.wire) - 1
                if index < len(self.replies) and self.replies[index] is not None:
                    self.udp.sendto(self.replies[index], peer)
            elif self.stopped.is_set():
                return

    def finish(self):
        self.stopped.set()
        self.thread.join()


class WSDiscoveryTest(unittest.TestCase):
    def decode(self, result, code=0):
        raw = result.stdout + result.stderr
        self.assertEqual(result.returncode, code, raw)
        for forbidden in (CANARY, "<e:Envelope", "JSON data must contain valid UTF-8 strings",
                          "invalid XML", "i/o timeout"):
            self.assertNotIn(forbidden, raw)
        row, = map(json.loads, result.stdout.splitlines())
        self.assertEqual(row["verdict"], "unknown")
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def fixture(self, replies=None, *, host="127.0.0.1", options=(), args=None, script=SCRIPT,
                status="completed", wire=None, rule_only=False):
        if replies is None:
            replies = (reply(), reply(1))
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.bind((host, 0))
            fixture = Loopback(udp, replies)
            try:
                if replies == (None, None):
                    deadline = "12s"
                elif None in replies:
                    deadline = "6s"
                else:
                    deadline = "1s"
                proc = invoke(
                    script, "--host", host, "--port", str(udp.getsockname()[1]), "--protocol", "udp",
                    "--state", "open", "--timeout", deadline, "--args", json.dumps(args or {}),
                    *options, timeout=15,
                )
            finally:
                fixture.finish()
        row = self.decode(proc, int(status == "error"))
        self.assertEqual(row["status"], status, row)
        if wire is None:
            wire = WIRE if status == "completed" else ()
        self.assertEqual(fixture.wire, list(wire))
        if status == "completed" and not rule_only:
            data = row["output"]["data"]
            self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
            self.assertEqual(data["module"]["transport"], "udp")
            return data
        return row

    def assert_assessment(self, data, counts=(0, 0), *, code="invalid_response", present=(),
                          attempted=(True, True)):
        device, wcf = counts
        observed = any(counts)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "observed" if observed else "inconclusive")
        self.assertEqual(assessment["confidence"], "high" if observed else "none")
        self.assertEqual(data["reason"]["code"], "observed" if observed else code)
        if not observed:
            self.assertNotIn("observations", assessment)
            return
        self.assertEqual(assessment["observations"], {
            "device_probe_attempted": attempted[0],
            "wcf_probe_attempted": attempted[1],
            "device_probe_matched": bool(device),
            "wcf_probe_matched": bool(wcf),
            "device_probe_match_count": device,
            "wcf_probe_match_count": wcf,
            "endpoint_reference_present": "endpoint_reference" in present,
            "types_present": "types" in present,
            "scopes_present": "scopes" in present,
            "xaddrs_present": "xaddrs" in present,
        })

    def test_wire_both_dialects_and_presence_union(self):
        device = reply(matches=f"<d:ProbeMatch>{EPR}{TYPES}</d:ProbeMatch>{EMPTY}")
        wcf = reply(1, matches=f"<d:ProbeMatch>{SCOPES}{XADDRS}</d:ProbeMatch>")
        data = self.fixture((device, wcf))
        self.assert_assessment(data, (2, 1), present=("endpoint_reference", "types", "scopes", "xaddrs"))
        self.assertEqual(data["io"], {
            "requests_attempted": 2, "requests_succeeded": 2, "requests_failed": 0,
            "bytes_received": len(device) + len(wcf), "max_requests": 2,
        })

    def test_one_dialect_matches_without_leaking_the_rejected_reply(self):
        device = reply(matches=f"<d:ProbeMatch>{EPR}{XADDRS}</d:ProbeMatch>")
        wcf = reply(1, matches=f"<d:ProbeMatch>{TYPES}{SCOPES}</d:ProbeMatch>")
        self.assert_assessment(self.fixture((device, wcf + b"<bad/>")), (1, 0),
                               present=("endpoint_reference", "xaddrs"))
        self.assert_assessment(self.fixture((device + b"trailing", wcf)), (0, 1),
                               present=("types", "scopes"))

    def test_timeout_on_either_dialect_and_dual_timeout(self):
        self.assert_assessment(self.fixture((None, reply(1))), (0, 1))
        self.assert_assessment(self.fixture((reply(), None)), (1, 0))
        data = self.fixture((None, None))
        self.assert_assessment(data, code="transport_error")
        self.assertEqual(data["io"]["requests_failed"], 2)

    def test_default_namespaces_bom_declaration_and_relationships(self):
        device = (
            f'\ufeff<?xml version="1.0" encoding="utf-8"?><Envelope xmlns="{SOAP}"><Header>'
            f'<Action xmlns="{WSA[0]}"> {WSD[0]}/ProbeMatc&#104;es </Action>'
            f'<RelatesTo xmlns="{WSA[0]}" RelationshipType="Reply">\n{IDS[0]}\t</RelatesTo>'
            f'</Header><Body><ProbeMatches xmlns="{WSD[0]}"><ProbeMatch>'
            f'<Types><![CDATA[{CANARY}]]></Types><é:Other xmlns:é="urn:extension"/>'
            "</ProbeMatch></ProbeMatches></Body></Envelope><!-- after document element -->\r\n"
        ).encode()
        wcf = reply(1, relationship=RELATIONSHIPS[1])
        self.assert_assessment(self.fixture((device, wcf)), (1, 1), present=("types",))
        self.assert_assessment(self.fixture((reply(relationship=RELATIONSHIPS[0]), b"bad")), (1, 0))
        for dialect in (0, 1):
            replies = [b"bad", b"bad"]
            replies[dialect] = reply(dialect, relationship=RELATIONSHIPS[1 - dialect])
            self.assert_assessment(self.fixture(replies))

    def test_direct_text_only_presence(self):
        payload = (
            f'<d:ProbeMatch><wrapper>{EPR}{SCOPES}</wrapper>'
            f'<a:EndpointReference><wrapper><a:Address>{CANARY}</a:Address></wrapper>'
            '<a:Address> &#xA; </a:Address></a:EndpointReference>'
            f'<d:Types><wrapper/>{CANARY}</d:Types>'
            f'<d:XAddrs xmlns:d="urn:wrong">{CANARY}</d:XAddrs></d:ProbeMatch>'
        )
        self.assert_assessment(self.fixture((reply(matches=payload), reply(1))), (1, 1))

    def test_rejected_envelopes_and_correlation(self):
        device = reply()
        correct = f"<a:RelatesTo>{IDS[0]}</a:RelatesTo>".encode()
        same_message_id = device.replace(f"urn:uuid:{CANARY}".encode(), IDS[0].encode())
        for name, invalid in {
            "wrong relation": same_message_id.replace(correct, correct.replace(IDS[0].encode(), IDS[1].encode())),
            "missing relation": same_message_id.replace(correct, b""),
            "duplicate relation": device.replace(correct, correct + correct),
            "nested relation": device.replace(correct, b"<wrapper>" + correct + b"</wrapper>"),
            "nonscalar relation": device.replace(b"</a:RelatesTo>", b"<child/></a:RelatesTo>"),
            "wrong action": device.replace(b"/ProbeMatches</a:Action>", b"/Probe</a:Action>"),
            "duplicate action": device.replace(b"<a:Action>", b"<a:Action/><a:Action>"),
            "wrong addressing namespace": device.replace(WSA[0].encode(), WSA[1].encode()),
            "wrong discovery namespace": device.replace(
                f'xmlns:d="{WSD[0]}"'.encode(), f'xmlns:d="{WSD[1]}"'.encode()),
            "wrong dialect": reply(1),
            "wrong SOAP namespace": device.replace(SOAP.encode(), b"http://schemas.xmlsoap.org/soap/envelope/"),
            "SOAP Fault": device.replace(b"<d:ProbeMatches><d:ProbeMatch/></d:ProbeMatches>", b"<e:Fault/>"),
            "extra body child": device.replace(b"</e:Body>", b"<e:Fault/></e:Body>"),
            "extra header": device.replace(b"<e:Header>", b"<e:Header/><e:Header>"),
            "zero matches": reply(matches=""),
            "nested matches": reply(matches=f"<wrapper>{EMPTY}</wrapper>"),
            "unexpected match sibling": reply(matches=EMPTY + "<extension/>"),
            "HTML": b"<html><body>login</body></html>",
        }.items():
            with self.subTest(name=name):
                self.assert_assessment(self.fixture((invalid, b"bad")))

    def test_rejected_xml(self):
        device = reply()
        for name, invalid in {
            "DTD and external entity": (
                b'<!DOCTYPE e:Envelope [<!ENTITY x SYSTEM "file:///dev/null">]>' + device
            ).replace(b"<d:ProbeMatch/>", b"<d:ProbeMatch><d:Types>&x;</d:Types></d:ProbeMatch>"),
            "entity declaration": b'<!ENTITY x "placeholder">' + device,
            "element declaration": b"<!ELEMENT x ANY>" + device,
            "attribute declaration": b"<!ATTLIST x id CDATA #IMPLIED>" + device,
            "PI": device.replace(b"<e:Header>", b"<e:Header><?fixture test?>"),
            "bad encoding": b'<?xml version="1.0" encoding="UTF-16"?>' + device,
            "declaration missing version": b'<?xml encoding="utf-8"?>' + device,
            "declaration missing leading space": b'<?xmlversion="1.0"?>' + device,
            "declaration adjacent attributes": b'<?xml version="1.0"encoding="utf-8"?>' + device,
            "forbidden byte": device.replace(b"<d:ProbeMatch/>", b"<d:ProbeMatch>\x0b</d:ProbeMatch>"),
            "unknown entity": reply(matches=EMPTY + "<d:ProbeMatch><d:Types>&unknown;</d:Types></d:ProbeMatch>"),
            "bad decimal": reply(matches="<d:ProbeMatch><d:Types>&#11;</d:Types></d:ProbeMatch>"),
            "surrogate": reply(matches="<d:ProbeMatch><d:Types>&#xD800;</d:Types></d:ProbeMatch>"),
            "above Unicode": reply(matches="<d:ProbeMatch><d:Types>&#x110000;</d:Types></d:ProbeMatch>"),
            "integer wrap": reply(matches="<d:ProbeMatch><d:Types>&#x10000000000000020;</d:Types></d:ProbeMatch>"),
            "unbound prefix": reply(matches="<d:ProbeMatch><unknown:Types/></d:ProbeMatch>"),
            "unbound attribute prefix": reply(matches='<d:ProbeMatch p:value="1"/>'),
            "expired namespace": reply(matches='<d:ProbeMatch><x xmlns:p="urn:p"/><p:x/></d:ProbeMatch>'),
            "duplicate expanded attrs": reply(matches='<d:ProbeMatch xmlns:x="urn:t" xmlns:y="urn:t" x:v="1" y:v="2"/>'),
            "adjacent attrs": reply(matches='<d:ProbeMatch a="1"b="2"/>'),
            "unclosed": device[:-1],
            "mismatched": device.replace(b"</e:Header>", b"</e:Body>"),
            "multiple roots": device + b"<other/>",
            "trailing text": device + b"trailing text",
            "trailing unclosed comment": device + b"<!-- unclosed",
            "invalid CDATA close": reply(matches="<d:ProbeMatch>]]></d:ProbeMatch>"),
            "invalid comment": reply(matches="<d:ProbeMatch><!--bad--comment--></d:ProbeMatch>"),
        }.items():
            with self.subTest(name=name):
                self.assert_assessment(self.fixture((invalid, b"bad")))

    def test_parser_and_wire_limits(self):
        def nested(count):
            return reply(matches="<d:ProbeMatch>" + "<x>" * count + "</x>" * count + "</d:ProbeMatch>")

        def children(count):
            return reply(matches="<d:ProbeMatch>" + "<x/>" * count + "</d:ProbeMatch>")

        def attrs(count):
            return reply(matches="<d:ProbeMatch" + "".join(f' a{i}="v"' for i in range(count)) + "/>")

        for payload, count in ((nested(28), 1), (children(504), 1), (attrs(32), 1),
                               (reply(matches=EMPTY * 64), 64)):
            with self.subTest(size=len(payload), match_count=count):
                self.assert_assessment(self.fixture((payload, b"bad")), (count, 0))
        for payload in (nested(29), children(505), attrs(33), reply(matches=EMPTY * 65)):
            self.assert_assessment(self.fixture((payload, b"bad")))

    def test_read_limit_at_capability_boundary(self):
        device = reply()
        limit = 16384
        at_limit = device + b" " * (limit - len(device))
        # Exercise the real UDP boundary where the OS supports this datagram size.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            try:
                udp.sendto(at_limit + b" ", udp.getsockname())
            except OSError as error:
                if error.errno != errno.EMSGSIZE:
                    raise
            else:
                self.assert_assessment(self.fixture((at_limit, b"bad")), (1, 0))
                self.assert_assessment(self.fixture((at_limit + b" ", b"bad")), code="transport_error")

        # Exercise the shared accessor even on systems with a lower UDP send limit.
        source = SCRIPT.read_text()
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / SCRIPT.name
            for size, truncated, count, reason in (
                (limit, "false", 1, "observed"),
                (limit + 1, "false", 0, "response_incomplete"),
                (limit, "true", 0, "response_incomplete"),
            ):
                with self.subTest(size=size, truncated=truncated):
                    stub = f"""local sirius = {{ call = function(name, payload, limit)
  assert(name == "udp.exchange" and limit == 16384)
  if #payload == 597 then
    local data = [=[{device.decode()}]=]
    return {{ data = data .. string.rep(" ", {size} - #data), truncated = {truncated} }}
  end
  assert(#payload == 578)
  return {{ data = "bad" }}
end }}
"""
                    marker = "-- === BEGIN SCRIBE OBSERVATION CORE ==="
                    script.write_text(source.replace(marker, stub + marker, 1))
                    self.assert_assessment(self.fixture(script=script, wire=()), (count, 0), code=reason)

    def test_invalid_utf8_does_not_stop_the_other_exchange(self):
        invalid = reply(matches="<d:ProbeMatch>ZZZ</d:ProbeMatch>").replace(b"ZZZ", b"\xff")
        self.assert_assessment(self.fixture((invalid, b"bad")), code="transport_error")
        self.assert_assessment(self.fixture((invalid, reply(1))), (0, 1))

    def test_loopback_tls_dispatch_and_argument_rules(self):
        strict = {"dispatch_mode": "identity-filtered"}
        self.assert_assessment(self.fixture(host="::1"), (1, 1))
        self.assert_assessment(self.fixture(options=("--host", "pinned.invalid", "--ip", "127.0.0.1")), (1, 1))
        self.assert_assessment(self.fixture(args={"ipv4_prefix_length": 30}), (1, 1))
        self.fixture(options=("--tls",), status="skipped")
        self.fixture(args={"dispatch_mode": "disabled"}, status="skipped")
        self.fixture(args=strict, status="skipped")
        for options in (("--service", "wsdd"), ("--service", "ws-discovery"), ("--product", "WS-Discovery")):
            self.assert_assessment(self.fixture(options=options, args=strict), (1, 1))
        for args in ({"ipv4_prefix_length": n} for n in (-1, 33, True, 24.5, "24")):
            self.fixture(args=args, status="error")
        for args in ({"skip_conflicting_product_at": 0}, {"dispatch_mode": "wrong"}, {"payload": "x"}):
            self.fixture(args=args, status="error")

    def test_non_unicast_rules_without_network(self):
        # Call only the pure rule for non-loopback IPs, even if a guard regresses.
        tail = """local module = ObservationCore.compose(MODULE_SPEC)
return {
  api_version = 1,
  action = function(target, args)
    target.host, target.ip = args.host, args.ip
    local permitted = module.rule(target, { ipv4_prefix_length = args.prefix })
    local _, code = MODULE_SPEC.guard(target, { ipv4_prefix_length = args.prefix })
    return { verdict = "unknown", data = { permitted = permitted, code = code } }
  end,
}
"""
        tests = (
            ("255.255.255.255", "", 32, False), ("239.255.255.250", "", None, False),
            ("ff02::c", "", None, False), ("0.0.0.0", "", None, False), ("::", "", None, False),
            ("localhost", "", None, False), ("localhost", "127.0.0.1", None, True),
            ("127.0.0.1", "239.255.255.250", None, False), ("127.0.0.1", "::", None, False),
            ("127.0.0.3", "", None, False), ("127.0.0.3", "", 30, False),
            ("127.0.0.3", "", 31, True), ("192.0.2.127", "", 25, False),
            ("192.0.2.127", "", 24, True), ("127.0.0.1", "", 0, True),
            ("::1", "", None, True),
        )
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / SCRIPT.name
            script.write_text(SCRIPT.read_text().replace("return ObservationCore.compose(MODULE_SPEC)", tail))
            for host, ip, prefix, permitted in tests:
                with self.subTest(host=host, ip=ip, prefix=prefix):
                    row = self.fixture(script=script, wire=(), args={"host": host, "ip": ip, "prefix": prefix},
                                       rule_only=True)
                    self.assertEqual(row["output"]["data"], {
                        "permitted": permitted, **({} if permitted else {"code": "unicast_ip_required"}),
                    })

    def test_zero_argument_accessors_and_budget(self):
        source = SCRIPT.read_text()
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / SCRIPT.name
            for name in ("wsdd_probe_devices", "wsdd_probe_wcf_services"):
                call = f"ctx.{name}()"
                self.assertIn(call, source)
                script.write_text(source.replace(call, f'ctx.{name}("x")'))
                self.fixture(script=script, status="error",
                             wire=() if name == "wsdd_probe_devices" else WIRE[:1])

            script.write_text(source.replace("max_requests = 2", "max_requests = 1"))
            data = self.fixture((b"bad",), script=script, wire=WIRE[:1])
            self.assert_assessment(data, code="request_budget_exceeded")
            self.assertEqual(data["io"]["requests_attempted"], 1)
            data = self.fixture((reply(),), script=script, wire=WIRE[:1])
            self.assert_assessment(data, (1, 0), attempted=(True, False))

    def test_compose_drift_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            subprocess.run(
                ["python3", "-B", str(SCRIBE / "authoring" / "compose.py"), "--spec",
                 str(HERE / "wsdd-discover.spec.lua"), "--out", str(output), "--check-with", CLI],
                check=True, capture_output=True, timeout=10,
            )
            self.assertEqual(output.read_bytes(), SCRIPT.read_bytes())
        result = invoke(SCRIPT, "--list-modules")
        self.assertEqual(result.returncode, 0, result.stderr)
        row, = map(json.loads, result.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["udp"]})
        self.assertEqual(row["warnings"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", required=True)
    options, unittest_options = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[__file__, *unittest_options])
