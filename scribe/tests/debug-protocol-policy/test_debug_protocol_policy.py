#!/usr/bin/env python3
"""Verify the debug protocol exposure policy against loopback TCP/UDP fixtures."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
from select import select
import socket
import struct
import subprocess
import sys
import tempfile
from threading import Event, Thread
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "debug-protocol-policy.lua"
CLI = None
IPV4 = "127.0.0.1"
POLICY_ID = "fixture.debug-policy-1"
VID_PREFIX = "SCRIBE-DEBUG-PROTOCOL-POLICY-"
HANDSHAKE = b"JDWP-Handshake"
VERSION_CMD = bytes.fromhex("0000000b00000001000101")
XID = 0x53524955
WDB_REQUEST = bytes.fromhex(
    "53524955 00000000 00000002 55555555 00000001 00000001"
    " 00000000 00000000 00000000 00000000"
    " ffff 5512 0000003c 00000001 00000002 00000000 00000000"
)
END_RESPONSE = b"AB\x00\x02\x05\x01"
SET_COOKIE, SET_COOKIE2, WWW_AUTHENTICATE = 0xA007, 0xA008, 0xA00B
CANARY = b"FixturePrivate-"


def jstr(value):
    return struct.pack(">I", len(value)) + value


def version_body(description=CANARY + b"VM-description", major=17, minor=2,
                 vm_version=CANARY + b"VM-version", vm_name=CANARY + b"VM-name"):
    return (jstr(description) + struct.pack(">ii", major, minor)
            + jstr(vm_version) + jstr(vm_name))


def jdwp_reply(body=b"", *, pkt_id=1, flags=0x80, error=0, length=None):
    size = 11 + len(body) if length is None else length
    return struct.pack(">IIBH", size, pkt_id, flags, error) + body


def opaque(raw):
    return struct.pack(">I", len(raw)) + raw + b"\0" * (-len(raw) % 4)


def rpc_reply(agent=CANARY + b"WDB-agent\0", vxworks=CANARY + b"VxWorks-version\0", *,
              xid=XID, msg_type=1, reply_stat=0, verifier=b"", accept_stat=0, wdberr=0,
              include_optional=True):
    prefix = struct.pack(">III", xid, msg_type, reply_stat)
    if reply_stat:
        return prefix + struct.pack(">II", 1, 1)  # AUTH_ERROR, AUTH_BADCRED
    prefix += struct.pack(">I", 0) + opaque(verifier) + struct.pack(">I", accept_stat)
    if accept_stat:
        return prefix
    reply = prefix + struct.pack(">III", 60, 1, wdberr) + opaque(agent)
    if include_optional:
        reply += struct.pack(">III", 1500, 0, 1) + opaque(vxworks)
        reply += CANARY + b"bootline\0" + CANARY + b"BSP\0"
    return reply


def ajp_string(value):
    return b"\xff\xff" if value is None else struct.pack(">H", len(value)) + value + b"\0"


def forward_request(remote_addr, server_name, port):
    """Independently encode the only permitted request, with a single Host header."""
    body = (b"\x02\x02" + ajp_string(b"HTTP/1.1") + ajp_string(b"/")
            + ajp_string(remote_addr) + ajp_string(None) + ajp_string(server_name)
            + struct.pack(">HBHH", port, 0, 1, 0xA00B) + ajp_string(server_name) + b"\xff")
    return struct.pack(">HH", 0x1234, len(body)) + body


def packet(body):
    return b"AB" + struct.pack(">H", len(body)) + body


def send_headers(status, headers=(), message=CANARY + b"status-message", *, trailer=b""):
    body = b"\x04" + struct.pack(">H", status) + ajp_string(message) + struct.pack(">H", len(headers))
    for name, value in headers:
        body += struct.pack(">H", name) if isinstance(name, int) else ajp_string(name)
        body += ajp_string(value)
    return packet(body + trailer)


def body_chunk(data):
    return packet(b"\x03" + struct.pack(">H", len(data)) + data + b"\0")


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


@contextmanager
def loopback(protocol, address, session=None, reply=None):
    """Record every TCP connection or UDP datagram at one ephemeral port."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    socktype = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with socket.socket(family, socktype) as listener:
        listener.bind((address, 0))
        if protocol == "tcp":
            listener.listen()
        requests, errors = [], []
        done = Event()

        def serve():
            try:
                while True:
                    if not select([listener], [], [], 0 if done.is_set() else 0.01)[0]:
                        if done.is_set():
                            return
                        continue
                    if protocol == "udp":
                        data, peer = listener.recvfrom(65535)
                        requests.append(data)
                        if len(requests) == 1 and reply is not None:
                            listener.sendto(reply, peer)
                    else:
                        conn, _ = listener.accept()
                        with conn:
                            record = bytearray()
                            requests.append(record)
                            if len(requests) == 1 and session is not None:
                                conn.settimeout(4)
                                try:
                                    session(conn, record)
                                except (BrokenPipeError, ConnectionResetError):
                                    pass
            except Exception as error:
                errors.append(error)

        thread = Thread(target=serve)
        thread.start()
        try:
            yield listener.getsockname()[1], requests
        finally:
            done.set()
            thread.join()
            if errors:
                raise errors[0]


def drain(sock, record):
    while chunk := sock.recv(4096):
        record.extend(chunk)


def jdwp_session(second, *, first=HANDSHAKE, echo=False):
    def session(sock, record):
        hello = read_exact(sock, len(HANDSHAKE))
        record.extend(hello)
        if first is None:
            return
        sock.sendall(hello if echo else first)
        if len(first) != len(HANDSHAKE):
            return
        command = read_exact(sock, len(VERSION_CMD))
        record.extend(command)
        sock.sendall(command if echo else second)
        # The second exchange read waits for EOF; keep reading to catch extra commands.
        sock.shutdown(socket.SHUT_WR)
        drain(sock, record)
    return session


def ajp_session(reply):
    def session(sock, record):
        header = read_exact(sock, 4)
        record.extend(header)
        if len(header) == 4:
            record.extend(read_exact(sock, struct.unpack_from(">H", header, 2)[0]))
        sock.sendall(reply)
        sock.shutdown(socket.SHUT_WR)
        drain(sock, record)
    return session


def invoke(*options, script=SCRIPT, **kwargs):
    return subprocess.run(
        [CLI, "--dialect", "sirius", "--script", str(script), *options],
        capture_output=True, text=True, timeout=15, **kwargs,
    )


def invoke_source(source, *options, pass_fds=()):
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stream:
        stream.write(source)
        stream.seek(0)
        fd = stream.fileno()
        return invoke(*options, script=f"/dev/fd/{fd}", pass_fds=(*pass_fds, fd))


class DebugProtocolPolicyTest(unittest.TestCase):
    def fixture(self, check, *, address=IPV4, session=None, reply=None, facts=None,
                overrides=None, missing=(), no_probe=False, clean_verdict=False, cli_skipped=False):
        protocol = (facts or {}).get("protocol", "udp" if check == "wdb" else "tcp")
        with loopback(protocol, address, session, reply) as (port, requests):
            fact = {"host": address, "ip": address, "port": port,
                    "protocol": protocol, "state": "open", "tls": False, **(facts or {})}
            args = {"endpoint_ip": fact["ip"] or address, "endpoint_port": port,
                    "check": check, "policy_id": POLICY_ID, "vantage_class": "loopback",
                    "disallow_exposure": True, **(overrides or {})}
            for name in missing:
                args.pop(name)
            with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stream:
                json.dump([fact], stream)
                stream.seek(0)
                # A regular temporary descriptor keeps generated facts out of the worktree.
                fd = stream.fileno()
                options = ("--facts", f"/dev/fd/{fd}", "--args", json.dumps(args),
                           "--exhaustive", "--timeout", "2s")
                if clean_verdict:
                    # Nested match metadata gates clean verdicts on a product match.
                    # Use the equivalent legacy transport hint to verify the Lua
                    # result through the same GoLua runtime and real capability calls.
                    header = '-- scribe: {"match":{"protocols":["tcp","udp"]}}'
                    source = SCRIPT.read_text(encoding="utf-8")
                    self.assertIn(header, source)
                    source = source.replace(header, '-- scribe: {"protocols":["tcp","udp"]}', 1)
                    proc = invoke_source(source, *options, pass_fds=(fd,))
                else:
                    proc = invoke(*options, pass_fds=(fd,))

        transcript = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, transcript)
        self.assertNotIn(CANARY.decode(), transcript)
        self.assertNotIn(CANARY.hex(), transcript.lower())
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], "skipped" if cli_skipped else "completed", row)
        if no_probe:
            self.assertEqual(requests, [], "guard unexpectedly connected or sent a datagram")
        return row, [bytes(req) for req in requests], port

    def jdwp(self, second, *, first=HANDSHAKE, echo=False, **kwargs):
        row, requests, _ = self.fixture("jdwp", session=jdwp_session(second, first=first, echo=echo), **kwargs)
        expected = HANDSHAKE + (VERSION_CMD if first is not None and len(first) == 14 else b"")
        self.assertEqual(requests, [expected])
        return row

    def wdb(self, reply, **kwargs):
        row, requests, _ = self.fixture("wdb", reply=reply, **kwargs)
        self.assertEqual(len(WDB_REQUEST), 64)
        self.assertEqual(requests, [WDB_REQUEST])
        return row

    def ajp(self, reply, *, host=IPV4, **kwargs):
        row, requests, port = self.fixture("ajp", session=ajp_session(reply), facts={"host": host}, **kwargs)
        server_name = host.encode()
        expected = forward_request(IPV4.encode(), server_name, port)
        self.assertEqual(requests, [expected])
        self.assertNotIn(b"javax.servlet", requests[0])
        host_header_size = 2 + len(ajp_string(server_name))
        header = requests[0][-(host_header_size + 1):-1]  # Exclude ARE_DONE.
        self.assertNotIn(b"\xa0\x05", header)  # Authorization header code
        return row

    def assert_outcome(self, row, outcome, reason, **extra):
        output = row["output"]
        complete = outcome == "not_matched"
        self.assertEqual(row["verdict"], "not_vulnerable" if complete else "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(output.get("findings"))
        self.assertEqual(output["data"], {
            "outcome": outcome, "reason": reason, "observation_complete": complete, **extra,
        })
        self.assertIs(output["data"]["observation_complete"], complete)

    def assert_inconclusive(self, row, reason, **extra):
        self.assert_outcome(row, "inconclusive", reason, **extra)

    def assert_not_matched(self, row, protocol, reason, **extra):
        self.assert_outcome(row, "not_matched", reason, protocol=protocol, **extra)

    def assert_matched(self, row, protocol, finding_id, condition, severity, fields, **metadata):
        self.assertEqual(row["verdict"], "vulnerable", row)
        output = row["output"]
        self.assertEqual(output["data"], {
            "outcome": "matched", "protocol": protocol, "observation_complete": True, **fields,
        })
        finding, = output["findings"]
        self.assertEqual(finding["id"], finding_id)
        self.assertEqual(finding["severity"], severity)
        self.assertTrue(finding["title"])
        self.assertTrue(finding["evidence"])
        self.assertTrue(finding["references"])
        self.assertEqual(finding["metadata"], {
            "condition_id": VID_PREFIX + condition, "protocol": protocol,
            "transport_encrypted": False, "policy_id": POLICY_ID, "vantage_class": "loopback",
            "policy_match": True, "observation_complete": True, **fields, **metadata,
        })
        for key, value in fields.items():
            if isinstance(value, bool):
                self.assertIs(output["data"][key], value)
                self.assertIs(finding["metadata"][key], value)

    def test_cli_metadata(self):
        checked = invoke("--check")
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        listing = invoke("--list-modules")
        self.assertEqual(listing.returncode, 0, listing.stdout + listing.stderr)
        module, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(module["match"], {"protocols": ["tcp", "udp"]})
        self.assertEqual(module["warnings"], [])

    def test_cli_gates_clean_verdict_without_product_match(self):
        row = self.jdwp(b"", echo=True, cli_skipped=True)
        self.assertEqual(row["verdict"], "unknown")
        self.assertEqual(row["output"]["skip_reason"],
                         "clean verdict requires a matching declared product identification")
        self.assertFalse(row["output"].get("findings"))

    def test_jdwp_version(self):
        for state, major, minor in (("open", 0, 1000),
                                    ("", 17, 2), ("unfiltered", 17, 2), ("open|filtered", 17, 2)):
            with self.subTest(state=state):
                row = self.jdwp(jdwp_reply(version_body(major=major, minor=minor)), facts={"state": state})
                self.assert_matched(row, "jdwp", "jdwp-exposed", "JDWP-EXPOSED", "high", {
                    "handshake_echoed": True, "version_reply": True, "jdwp_major": major, "jdwp_minor": minor,
                }, authenticated=False)

    def test_jdwp_echo_and_mismatches(self):
        cases = (
            ("echo", b"", {"echo": True}, True),
            ("SSH banner", b"H_9.0\r\n", {"first": b"SSH-2.0-OpenSS"}, False),
            ("wrong id", jdwp_reply(version_body(), pkt_id=2), {}, True),
            ("command flags", jdwp_reply(version_body(), flags=0), {}, True),
            ("reserved flag", jdwp_reply(version_body(), flags=0x81), {}, True),
        )
        for name, second, kwargs, echoed in cases:
            with self.subTest(case=name):
                self.assert_not_matched(self.jdwp(second, clean_verdict=True, **kwargs), "jdwp", "not_jdwp",
                                        handshake_echoed=echoed, version_reply=False)

    def test_jdwp_error_and_transport(self):
        row = self.jdwp(jdwp_reply(error=100))
        self.assert_inconclusive(row, "jdwp_error_reply", protocol="jdwp", error_code=100,
                                 handshake_echoed=True, version_reply=False)
        self.assert_inconclusive(self.jdwp(jdwp_reply(b"\0", error=100)), "invalid_response")
        for first in (None, HANDSHAKE[:10]):
            with self.subTest(first=first):
                self.assert_inconclusive(self.jdwp(b"", first=first), "transport_error")

    def test_jdwp_incomplete_and_invalid_frames(self):
        body = version_body()
        full = jdwp_reply(body)
        for label, payload, reason in (
            ("empty", b"", "response_incomplete"),
            ("short header", full[:10], "response_incomplete"),
            ("short body", full[:-1], "response_incomplete"),
            ("short length", jdwp_reply(length=10), "invalid_response"),
            ("oversized length", jdwp_reply(length=16385), "invalid_response"),
            ("oversized frame", jdwp_reply(b"x" * 16374), "invalid_response"),
            ("trailing byte outside frame", full + b"\0", "invalid_response"),
            ("trailing byte inside frame", jdwp_reply(body + b"\0"), "invalid_response"),
        ):
            with self.subTest(case=label):
                self.assert_inconclusive(self.jdwp(payload), reason)

    def test_jdwp_invalid_version_fields(self):
        for kwargs in ({"description": b"\xff"}, {"vm_name": b"\xc3"}, {"vm_version": b"\x80"},
                       {"major": -1}, {"major": 1001}, {"minor": -1}, {"minor": 1001}):
            with self.subTest(fields=kwargs):
                self.assert_inconclusive(self.jdwp(jdwp_reply(version_body(**kwargs))), "invalid_response")
        for body in (jstr(b"short")[:-1], version_body()[:-1], jstr(b"desc") + b"\0" * 7):
            with self.subTest(size=len(body)):
                self.assert_inconclusive(self.jdwp(jdwp_reply(body)), "invalid_response")

    def assert_wdb_matched(self, row, *, agent=True, vxworks=True):
        self.assert_matched(row, "wdb", "wdb-exposed", "WDB-EXPOSED", "high", {
            "wdb_connect_accepted": True, "agent_version_present": agent, "vxworks_version_present": vxworks,
        }, authenticated=False)

    def test_wdb_ipv4_and_ipv6(self):
        for address in (IPV4, "::1"):
            with self.subTest(address=address):
                self.assert_wdb_matched(self.wdb(rpc_reply(verifier=b"abc"), address=address))

    def test_wdb_absent_version_fields(self):
        self.assert_wdb_matched(self.wdb(rpc_reply(include_optional=False)), vxworks=False)
        self.assert_wdb_matched(self.wdb(rpc_reply(agent=b"", vxworks=b"\0\0")), agent=False, vxworks=False)
        self.assert_wdb_matched(self.wdb(rpc_reply(agent=b"A" * 96 + b"\0\0", vxworks=b"")), vxworks=False)

    def test_wdb_explicit_rejections(self):
        self.assert_not_matched(self.wdb(rpc_reply(reply_stat=1), clean_verdict=True),
                                "wdb", "rpc_denied", wdb_connect_accepted=False)
        for code in range(1, 6):
            with self.subTest(accept_stat=code):
                self.assert_not_matched(self.wdb(rpc_reply(accept_stat=code), clean_verdict=True), "wdb", "rpc_rejected",
                                        wdb_connect_accepted=False, accept_stat=code)
        self.assert_not_matched(self.wdb(rpc_reply(wdberr=0xC0000000), clean_verdict=True),
                                "wdb", "wdb_error", wdb_connect_accepted=False)

    def test_wdb_invalid_and_truncated_replies(self):
        for label, payload in (
            ("wrong XID", rpc_reply(xid=1)), ("not a reply", rpc_reply(msg_type=0)),
            ("bad reply status", rpc_reply(reply_stat=2)), ("bad accept status", rpc_reply(accept_stat=6)),
            ("non-printable agent", rpc_reply(agent=b"2.0\xff\0")),
            ("embedded NUL", rpc_reply(agent=b"2\0.0\0")),
            ("oversized agent", rpc_reply(agent=b"a" * 97)),
            ("non-printable runtime", rpc_reply(vxworks=b"\t\0")), ("garbage", b"\xff" * 40),
        ):
            with self.subTest(case=label):
                self.assert_inconclusive(self.wdb(payload), "invalid_response")
        full = rpc_reply(verifier=b"abc")
        agent_end = 40 + len(opaque(CANARY + b"WDB-agent\0"))
        for length in (1, 4, 8, 12, 16, 23, 24, 28, 32, 36, 40, 50, agent_end + 1, agent_end + 13):
            with self.subTest(length=length):
                self.assert_inconclusive(self.wdb(full[:length]), "response_incomplete")

    def test_wdb_unicast_guards(self):
        for address in ("0.0.0.0", "0.1.2.3", "224.0.0.1", "255.255.255.255", "::", "ff02::1"):
            with self.subTest(ip=address):
                row, _, _ = self.fixture("wdb", address="::1" if ":" in address else IPV4,
                                         facts={"ip": address}, no_probe=True)
                self.assert_outcome(row, "not_assessed", "unicast_ip_required")

    def test_lua_guards_make_no_capability_calls(self):
        # Some invalid arguments/targets are rejected or normalized by the
        # CLI before Lua. Count calls at the capability boundary as well;
        # a socket bound to loopback would not see a multicast send.
        source = r'''
local calls = 0
local sirius = { call = function() calls = calls + 1; error("unexpected call") end }
local policy = (function()
''' + SCRIPT.read_text(encoding="utf-8") + r'''
end)()
return { api_version = 1, action = function()
  local args = {
    check = "wdb", endpoint_port = 12345, policy_id = "guards",
    vantage_class = "loopback", disallow_exposure = true, endpoint_ip = "127.0.0.1",
  }
  local target = { protocol = "udp", port = 12345, state = "OPEN", ip = args.endpoint_ip }
  local function check(t, a, reason)
    local result = policy.action(t, a)
    assert(calls == 0, "guard called a capability: " .. reason)
    assert(result.verdict == "unknown" and result.findings == nil)
    assert(result.data.outcome == "not_assessed" and result.data.observation_complete == false)
    assert(result.data.reason == reason, result.data.reason)
  end
  check(nil, args, "invalid_args")
  check(target, nil, "invalid_args")
  check(target, true, "invalid_args")
  check(target, args, "tls_forbidden")
  target.tls = false
  for _, ip in ipairs({ "0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1",
      "fixture.invalid", "2001::db8::1", ":::1", "::ffff:224.0.0.1" }) do
    target.ip, args.endpoint_ip = ip, ip
    check(target, args, "unicast_ip_required")
  end
  return { verdict = "unknown", data = { calls = calls } }
end }
'''
        proc = invoke_source(source, "--host", IPV4, "--ip", IPV4, "--port", "12345", "--protocol", "udp")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], "completed", row)
        self.assertEqual(row["output"]["data"], {"calls": 0})

    def test_ajp_exact_request_and_unauthenticated_2xx(self):
        reply = (send_headers(200, [(SET_COOKIE, b"JSESSIONID=" + CANARY + b"cookie"),
                                    (SET_COOKIE2, CANARY + b"cookie2")])
                 + body_chunk(CANARY + b"body") + END_RESPONSE)
        for host in (IPV4, "localhost"):
            with self.subTest(host=host):
                self.assert_matched(self.ajp(reply, host=host), "ajp13", "ajp-unauth-access",
                                    "AJP-UNAUTH-ACCESS", "high", {
                                        "http_status": 200, "auth_required": False, "credentials_sent": False,
                                    })

    def assert_weak_ajp(self, reply, schemes, count, omitted):
        self.assert_matched(self.ajp(reply), "ajp13", "ajp-cleartext-auth", "AJP-CLEARTEXT-AUTH", "medium", {
            "http_status": 401, "auth_required": True, "credentials_sent": False,
            "weak_schemes": schemes, "scheme_count": count, "omitted_secret_count": omitted,
        }, has_basic_over_cleartext="basic" in schemes, has_digest_md5="digest-md5" in schemes)

    def test_ajp_basic_with_private_fields(self):
        reply = (send_headers(401, [
            (WWW_AUTHENTICATE, b'bAsIc realm="' + CANARY + b'private, escaped \\"realm\\"", charset="UTF-8"'),
            (SET_COOKIE, CANARY + b"cookie"), (b"X-Private", CANARY + b"header"),
        ]) + body_chunk(CANARY + b"body") + body_chunk(b"") + END_RESPONSE)
        self.assert_weak_ajp(reply, ["basic"], 1, 0)

    def test_ajp_digest_and_combined_challenges(self):
        digest = (b'Digest realm="' + CANARY + b'realm", nonce="' + CANARY + b'nonce", opaque="'
                  + CANARY + b'opaque", domain="https://user@example.test/path?' + CANARY + b'domain"')
        for algorithm in (b"", b', algorithm="MD5"', b", ALGORITHM=mD5-sEsS"):
            with self.subTest(algorithm=algorithm):
                reply = send_headers(401, [(WWW_AUTHENTICATE, digest + algorithm)]) + END_RESPONSE
                self.assert_weak_ajp(reply, ["digest-md5"], 1, 3)
        reply = send_headers(401, [
            (b"WWW-Authenticate", digest + b', algorithm=MD5, Negotiate ' + CANARY + b"Token68=="),
            (WWW_AUTHENTICATE, b'Basic realm="' + CANARY + b'other-realm", BASIC realm="another"'),
        ]) + END_RESPONSE
        self.assert_weak_ajp(reply, ["basic", "digest-md5"], 3, 4)

    def test_ajp_non_matching_replies(self):
        for challenges, scheme_count, omitted in (
            ([b'Digest algorithm="SHA-256", nonce="' + CANARY + b'nonce"'], 1, 1),
            ([b'Bearer scope="' + CANARY + b'scope"', b"Negotiate " + CANARY + b"Token68=="], 2, 1),
            ([CANARY + b"UnknownScheme"], 1, 0),
        ):
            with self.subTest(challenges=challenges):
                reply = send_headers(401, [(WWW_AUTHENTICATE, value) for value in challenges]) + END_RESPONSE
                self.assert_not_matched(self.ajp(reply, clean_verdict=True), "ajp13", "strong_auth_challenge",
                                        http_status=401, auth_required=True, credentials_sent=False,
                                        scheme_count=scheme_count, omitted_secret_count=omitted)
        for status, message in ((403, b"Forbidden"), (407, b"Proxy Authentication Required"),
                                (302, b"Found"), (404, b"Not Found")):
            with self.subTest(status=status):
                denied = status in (403, 407)
                reason = "access_denied" if denied else "non_2xx_response"
                self.assert_not_matched(self.ajp(send_headers(status, message=message) + END_RESPONSE, clean_verdict=True),
                                        "ajp13", reason, http_status=status, auth_required=denied,
                                        credentials_sent=False)

    def test_ajp_inconclusive_status_and_challenges(self):
        basic = [(WWW_AUTHENTICATE, b'Basic realm="' + CANARY + b'realm"')]
        for status, headers, reason in (
            (401, [], "missing_auth_challenge"),
            (401, [(WWW_AUTHENTICATE, b'Basic realm="unterminated')], "malformed_auth_challenge"),
            (401, [(WWW_AUTHENTICATE, b"Basic realm=")], "malformed_auth_challenge"),
            (401, [(WWW_AUTHENTICATE, None)], "malformed_auth_challenge"),
            (401, [(WWW_AUTHENTICATE, b'Digest algorithm="SHA-256", algorithm="MD5"')],
             "ambiguous_auth_challenge"),
            (401, [(WWW_AUTHENTICATE, b"Bearer scope=nonstandard/scope")], "ambiguous_auth_challenge"),
            (401, [(WWW_AUTHENTICATE, b"Bearer")] * 17, "ambiguous_auth_challenge"),
            (200, basic, "ambiguous_auth_challenge"),
            (302, basic, "ambiguous_auth_challenge"),
            (503, [], "non_actionable_status"),
            (100, [], "non_actionable_status"),
        ):
            with self.subTest(status=status, headers=headers):
                self.assert_inconclusive(self.ajp(send_headers(status, headers) + END_RESPONSE), reason,
                                         protocol="ajp13", http_status=status)

    def test_ajp_invalid_frames_and_transport(self):
        good = send_headers(200)
        for name, payload, reason in (
            ("magic", b"XY" + good[2:], "invalid_response"),
            ("GET_BODY_CHUNK", good + packet(b"\x06\x10\x00"), "invalid_response"),
            ("duplicate SEND_HEADERS", good + good, "invalid_response"),
            ("false delimiter in body", good + body_chunk(b"xx" + END_RESPONSE + CANARY), "response_incomplete"),
            ("no headers", b"", "response_incomplete"),
            ("short header", good + b"AB\0", "response_incomplete"),
            ("body before headers", body_chunk(b"x") + good, "invalid_response"),
            ("body without NUL", good + packet(b"\x03\x00\x01x"), "invalid_response"),
            ("empty packet", packet(b""), "invalid_response"),
            ("status 99", send_headers(99), "invalid_response"),
            ("status 600", send_headers(600), "invalid_response"),
            ("unknown coded header", send_headers(200, [(0xA00C, CANARY)]), "invalid_response"),
            ("header trailer", send_headers(200, trailer=b"\0"), "invalid_response"),
        ):
            with self.subTest(case=name):
                self.assert_inconclusive(self.ajp(payload + END_RESPONSE), reason)
        for reply in (b"", good, good + END_RESPONSE[:4]):
            with self.subTest(length=len(reply)):
                self.assert_inconclusive(self.ajp(reply), "transport_error")

    def test_ajp_invalid_host_guard(self):
        row, _, _ = self.fixture("ajp", facts={"host": "a" * 256}, no_probe=True)
        self.assert_outcome(row, "not_assessed", "invalid_target")

    def test_zero_probe_endpoint_and_policy_guards(self):
        for check in ("jdwp", "wdb", "ajp"):
            for reason, kwargs in (
                ("endpoint_not_open", {"facts": {"state": "closed", "tls": True},
                                       "overrides": {"disallow_exposure": False}}),
                ("tls_forbidden", {"facts": {"tls": True}, "overrides": {"endpoint_ip": "127.0.0.2"}}),
                ("endpoint_mismatch", {"overrides": {"endpoint_ip": "127.0.0.2"}}),
                ("endpoint_mismatch", {"overrides": {"endpoint_port": 1}}),
                ("endpoint_mismatch", {"facts": {"ip": ""}}),
                ("protocol_mismatch", {"facts": {"protocol": "tcp" if check == "wdb" else "udp"},
                                       "overrides": {"disallow_exposure": False}}),
                ("policy_disabled", {"overrides": {"disallow_exposure": False}}),
            ):
                with self.subTest(check=check, reason=reason, kwargs=kwargs):
                    row, _, _ = self.fixture(check, no_probe=True, **kwargs)
                    self.assert_outcome(row, "not_assessed", reason)

    def test_zero_probe_invalid_args(self):
        for overrides in (
            {"policy_match": True}, {"check": "bogus"}, {"check": []}, {"vantage_class": "unknown"},
            {"policy_id": "-invalid"}, {"policy_id": "has space"}, {"policy_id": ""}, {"policy_id": "p" * 254},
            {"endpoint_port": 1234.5}, {"endpoint_port": "1234"}, {"endpoint_port": 0}, {"endpoint_port": 65536},
            {"endpoint_ip": "127.0.0.1 "}, {"endpoint_ip": "127.0.0.1\x00"}, {"endpoint_ip": ""},
            {"endpoint_ip": "1" * 254}, {"disallow_exposure": "true"},
        ):
            with self.subTest(overrides=overrides):
                row, _, _ = self.fixture("jdwp", overrides=overrides, facts={"state": "closed"}, no_probe=True)
                self.assert_outcome(row, "not_assessed", "invalid_args")
        for key in ("endpoint_ip", "endpoint_port", "check", "policy_id", "vantage_class", "disallow_exposure"):
            with self.subTest(missing=key):
                row, _, _ = self.fixture("jdwp", missing=(key,), no_probe=True)
                self.assert_outcome(row, "not_assessed", "invalid_args")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", required=True)
    options, unittest_args = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *unittest_args])
