#!/usr/bin/env python3
"""Exercise bitcoinrpc-info against loopback HTTP responses through Scribe."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
from select import select
import shutil
from socketserver import StreamRequestHandler, TCPServer
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
MODULE = SCRIBE / "bitcoinrpc-info.lua"
PATH = "/rest/chaininfo.json"
LIMIT = 16 * 1024
MAX_HEIGHT = 2**31 - 1
GENESIS = (HERE / "bitcoin-core-v29-regtest-genesis.json").read_bytes()
GENESIS_INFO = json.loads(GENESIS)
HASH = "0123456789ABCDEF" * 4


def chaininfo(**changes):
    info = {
        "chain": "main", "blocks": 900123, "headers": 900199, "bestblockhash": HASH,
        "balance": 124589.125, "version": "fixture-private-version",
        "peers": ["fixture-private-peer.example"], "warnings": ["fixture-private-warning"],
    }
    return json.dumps(info | changes, ensure_ascii=False).encode()


BODY = chaininfo()


class Handler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = []
        self.server.requests.append(request)
        while (line := self.rfile.readline(4096)) not in (b"", b"\r\n"):
            request.append(line)
        self.wfile.write(self.server.response)


class Loopback(TCPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.requests = []

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}"


@contextmanager
def serving(server):
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        thread.join()


class BitcoinRPCInfoTest(unittest.TestCase):
    loopback_runs = 0
    requests = 0
    zero_wire = 0

    @classmethod
    def tearDownClass(cls):
        print(f"{cls.loopback_runs} CLI loopback cases, {cls.requests} selected-endpoint GETs, "
              f"{cls.zero_wire} zero-wire runs, 0 secondary contacts")

    def fixture(self, body=BODY, *, height=None, reason=None, status=200, framing="length",
                args=None, service="", product="", confidence=None, state="open",
                protocol="tcp", host_only=False, expected="completed"):
        with Loopback() as selected, Loopback() as secondary:
            headers = [
                "Content-Type: application/json",
                "Connection: close",
                "Server: fixture-private-product/9.8.7",
                "Set-Cookie: fixture-private-cookie=1",
                f"Link: <{secondary.url}/fixture-private-link>; rel=next",
            ]
            # Keep the secondary listener open so even an attempted contact is observable.
            if 300 <= status < 400:
                headers.append(f"Location: {secondary.url}/fixture-private-redirect")
            if status in (401, 403):
                headers.append('WWW-Authenticate: Basic realm="fixture-private-realm"')
            if framing in ("length", "short", "conflicting"):
                headers.append(f"Content-Length: {len(body) + int(framing == 'short')}")
            if framing == "conflicting":
                headers.append(f"Content-Length: {len(body) + 1}")
            if framing in ("chunked", "unfinished_chunk"):
                headers.append("Transfer-Encoding: chunked")
                body = f"{len(body):X}\r\n".encode() + body + b"\r\n"
                if framing == "chunked":
                    body += b"0\r\n\r\n"
            selected.response = ("\r\n".join([
                f"HTTP/1.1 {status} fixture-private-status", *headers, "", "",
            ])).encode() + body

            host, port = selected.server_address
            command = [CLI, "--dialect", "sirius", "--script", str(MODULE),
                       "--args", json.dumps(args or {}), "--timeout", "2s"]
            with serving(selected):
                if confidence is None:
                    proc = subprocess.run(command + [
                        "--host", host, "--port", str(0 if host_only else port), "--protocol", protocol,
                        "--service", service, "--product", product, "--state", state,
                    ], capture_output=True, text=True, timeout=10)
                else:
                    facts = [{
                        "host": host, "port": port, "protocol": protocol, "state": state,
                        "service": service, "product": product, "confidence": confidence,
                    }]
                    with tempfile.TemporaryDirectory() as directory:
                        facts_path = Path(directory) / "facts.json"
                        facts_path.write_text(json.dumps(facts), encoding="utf-8")
                        proc = subprocess.run(command + ["--facts", str(facts_path)],
                                              capture_output=True, text=True, timeout=10)
            self.assertFalse(select([selected.socket], [], [], 0)[0], "unhandled selected-endpoint contact")
            self.assertFalse(select([secondary.socket], [], [], 0)[0], "secondary endpoint contacted")

        type(self).loopback_runs += 1
        type(self).requests += len(selected.requests)
        type(self).zero_wire += not selected.requests
        self.assertEqual(proc.returncode, int(expected == "error"), proc.stdout + proc.stderr)
        for private in ("fixture-private-", HASH, GENESIS_INFO["bestblockhash"], "124589.125", PATH):
            self.assertNotIn(private, proc.stdout + proc.stderr)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown", record)
        self.assertFalse(record.get("findings"))
        output = record.get("output", {})
        self.assertFalse(output.get("findings"))

        if expected != "completed":
            self.assertEqual(selected.requests, [])
            if reason:
                self.assertIn(reason, json.dumps(output))
            return {}

        request, = selected.requests
        self.assertEqual(request[0], f"GET {PATH} HTTP/1.1\r\n".encode())
        names = {line.partition(b":")[0].lower() for line in request[1:]}
        self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"}, names)
        self.assertIn(f"Host: {host}:{port}\r\n".encode(), request)

        data = output["data"]
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(data["identity"]["observed"], (
            {"confidence": "none"} if reason == "transport_error"
            else {"service": "http", "confidence": "high", "signals": ["http_response"]}
        ))
        if height is None:
            self.assertEqual(data["reason"]["code"], reason)
            self.assertEqual(assessment["outcome"], "unavailable" if reason == "transport_error" else "inconclusive")
            self.assertEqual(assessment["confidence"], "none")
            self.assertNotIn("observations", assessment)
        else:
            self.assertEqual(data["reason"]["code"], "chain_height_observed")
            self.assertEqual(assessment["outcome"], "observed")
            self.assertEqual(assessment["confidence"], "high")
            self.assertEqual(assessment["observations"], {"blocks": height})
        return data["identity"]["supplied"]

    def test_accepted_chaininfo(self):
        self.fixture(GENESIS, height=0)
        for chain in ("main", "test", "testnet4", "signet", "regtest"):
            with self.subTest(chain=chain):
                self.fixture(chaininfo(chain=chain), height=900123)
        self.fixture(chaininfo(blocks=MAX_HEIGHT, headers=MAX_HEIGHT), height=MAX_HEIGHT)
        self.fixture(chaininfo(blocks=10, headers=9), height=10)
        self.fixture(b" \t" + BODY + b"\r\n", height=900123)
        self.fixture(BODY.ljust(LIMIT), height=900123)
        self.fixture(chaininfo(ignored={"blocks": -1, "chain": "other", "note": "猫😀", "array": [None, True, -1.3e23]}),
                     height=900123)
        escaped = BODY.replace(b'"chain": "main"', br'"ch\u0061in": "m\u0061in"')
        escaped = escaped.replace(HASH.encode(), br'\u0030' + HASH[1:].encode())
        self.fixture(escaped, height=900123)
        self.fixture(BODY[:-1] + br', "extra":"\u0000\ud83d\ude00"}', height=900123)

    def test_height_and_corroboration(self):
        for key in ("chain", "blocks", "headers", "bestblockhash"):
            with self.subTest(missing=key):
                info = json.loads(BODY)
                del info[key]
                self.fixture(json.dumps(info).encode(), reason="invalid_chaininfo")
        for changes in (
            {"chain": "testnet"}, {"chain": "MAIN"}, {"chain": "fixture-private-chain"},
            {"chain": ["main"]}, {"chain": 1}, {"chain": None},
            {"blocks": -1}, {"blocks": MAX_HEIGHT + 1}, {"blocks": "5"}, {"blocks": True},
            {"blocks": None}, {"blocks": [5]}, {"blocks": {"value": 5}},
            {"headers": -1}, {"headers": MAX_HEIGHT + 1}, {"headers": "900199"},
            {"headers": 900199.0}, {"headers": False},
            {"bestblockhash": HASH[:-1]}, {"bestblockhash": HASH + "0"}, {"bestblockhash": HASH[:-1] + "g"},
            {"bestblockhash": 32}, {"bestblockhash": [HASH]},
        ):
            with self.subTest(changes=changes):
                self.fixture(chaininfo(**changes), reason="invalid_chaininfo")
        for token in (b"-0", b"+0", b"00", b"012", b"1.0", b"1e0", b"1E+0", b"1.", b"1e", b"1e+",
                      b"99999999999999999999"):
            with self.subTest(token=token):
                self.fixture(BODY.replace(b"900123", token), reason="invalid_chaininfo")

    def test_full_json_document_and_duplicate_names(self):
        for duplicate in (
            b'"blocks": 900123', b'"blocks": 1', b'"blocks": "900123"', br'"bl\u006fcks": 123',
            b'"chain": "main"', b'"headers": 900199', b'"bestblockhash": null',
            b'"version": null', br'"ignored": {"\ud83d\ude00": 0, "x": 0, "\u0078": 1}',
        ):
            with self.subTest(duplicate=duplicate):
                self.fixture(BODY[:-1] + b", " + duplicate + b"}", reason="invalid_chaininfo")
        for body in (
            b"{}", b"null", b"<html>" + BODY + b"</html>", b"[" + BODY + b"]",
            b'{"result":' + BODY + b"}", BODY[:-1], BODY + b"{}", BODY + b"null",
            BODY + b"\x00", b"\x0b" + BODY, BODY + b"\xef\xbb\xbf",
            BODY[:-1] + b",}", BODY[:-1] + b', "bad": [1,]}',
            BODY[:-1] + b', "bad": { "key" 0 }}', BODY[:-1] + b', "bad": [true false]}',
            BODY[:-1] + b', "bad": 1e--1}', BODY[:-1] + b', "bad": 01}',
            BODY[:-1] + b', "bad": "\x01"}', BODY[:-1] + br', "bad":"\z"}',
            BODY[:-1] + br', "bad":"\u0x00"}', BODY[:-1] + br', "bad":"\ud800"}',
            BODY[:-1] + br', "bad":"\ud800\u0061"}', BODY[:-1] + br', "bad":"\udc00"}',
            BODY[:-1] + b', "bad":' + b"[" * 33 + b"0" + b"]" * 33 + b"}",
        ):
            with self.subTest(body=body):
                self.fixture(body, reason="invalid_chaininfo")
        for invalid in (b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"):
            self.fixture(BODY[:-1] + b', "bad":"' + invalid + b'"}', reason="transport_error")

    def test_http_framing_status_and_no_secondary_contact(self):
        self.fixture(framing="eof", height=900123)
        self.fixture(framing="chunked", height=900123)
        for framing in ("short", "conflicting", "unfinished_chunk"):
            with self.subTest(framing=framing):
                self.fixture(framing=framing, reason="transport_error")
        self.fixture(BODY.ljust(LIMIT + 1), reason="incomplete_body")
        self.fixture(BODY.ljust(LIMIT) + b"{}", reason="incomplete_body")
        self.fixture(BODY[:-1].ljust(LIMIT) + b"}", framing="chunked", reason="incomplete_body")
        for status, reason in (
            (301, "redirect"), (302, "redirect"), (307, "redirect"),
            (401, "access_denied"), (403, "access_denied"),
            (404, "non_200_status"), (206, "non_200_status"), (503, "non_200_status"),
        ):
            with self.subTest(status=status):
                self.fixture(status=status, reason=reason)

    def test_dispatch_guards_and_invalid_args(self):
        strict = {"dispatch_mode": "identity-filtered"}
        self.fixture(args=strict, expected="skipped", reason="identity_missing")
        self.fixture(args=strict, service="ssh", expected="skipped", reason="identity_mismatch")
        self.fixture(args=strict, service="http", product="nginx", expected="skipped", reason="identity_mismatch")
        self.fixture(args=strict, service="bitcoinrpc", height=900123)
        self.fixture(args=strict, service="http", product="Bitcoin Core", height=900123)
        self.fixture(args={"dispatch_mode": "disabled"}, product="Bitcoin Core",
                     expected="skipped", reason="dispatch_disabled")
        self.fixture(product="nginx", service="not-http", height=900123)
        self.fixture(protocol="udp", expected="skipped", reason="script hints exclude")
        self.fixture(host_only=True, expected="skipped", reason="invalid_port")
        for state, reason in (("closed", "endpoint_closed"), ("filtered", "endpoint_filtered"),
                              ("closed|filtered", "endpoint_closed_or_filtered")):
            self.fixture(state=state, expected="skipped", reason=reason)
        for args in (
            {"path": "/fixture-private-path"}, {"headers": {"Authorization": "fixture-private-token"}},
            {"host": "fixture-private-host"}, {"credentials": "fixture-private-credentials"},
            {"dispatch_mode": "invalid"}, {"dispatch_mode": False},
            {"skip_conflicting_product_at": 0}, {"skip_conflicting_product_at": 1.01},
            {"skip_conflicting_product_at": False}, {"skip_conflicting_product_at": "0.9"},
            {"dispatch_mode": "disabled", "skip_conflicting_product_at": 0},
        ):
            with self.subTest(args=args):
                self.fixture(args=args, expected="error")

    def test_confidence_gate(self):
        cutoff = {"skip_conflicting_product_at": 0.9}
        weak = self.fixture(args=cutoff, product="nginx", confidence=0.89, height=900123)
        self.fixture(args=cutoff, product="Bitcoin Core", confidence=1.0, height=900123)
        if weak.get("confidence") is None:
            self.fixture(args=cutoff, product="nginx", confidence=0.9, height=900123)
            print("CLI omitted supplied confidence; strong-conflict skip was exercised only with the confidence-aware CLI")
        else:
            self.assertEqual(weak["confidence"], 0.89)
            self.fixture(args=cutoff, product="nginx", confidence=0.9, expected="skipped", reason="conflicting_product")

    def test_recomposition_and_cli_metadata(self):
        listing = subprocess.run([
            CLI, "--list-modules", "--dialect", "sirius", "--script", str(MODULE),
        ], check=True, capture_output=True, timeout=10)
        record, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(record["warnings"], [])
        self.assertEqual(record["match"], {"protocols": ["tcp"]})
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / MODULE.name
            subprocess.run([
                sys.executable, str(SCRIBE / "authoring" / "compose.py"),
                "--spec", str(HERE / "bitcoinrpc-info.spec.lua"),
                "--output", str(output), "--check-with", CLI,
            ], check=True, capture_output=True, timeout=10)
            self.assertEqual(output.read_bytes(), MODULE.read_bytes())

    @unittest.skipUnless(shutil.which("lua"), "Lua executable required for host metadata fixtures")
    def test_host_supplied_truncation_and_tls_metadata(self):
        # The standalone CLI does not provide the scanner's TLS/truncation metadata.
        # Inject host replies into the generated descriptor to exercise those fields.
        script = '''
        local module_path, fixture_path = ...
        local fixture = assert(io.open(fixture_path))
        local body = fixture:read("a")
        fixture:close()
        local response = { status = 200, body = body }
        local calls = 0
        sirius = { call = function(...)
          local cap, path = ...
          assert(select("#", ...) == 2 and cap == "http.get" and path == "/rest/chaininfo.json")
          calls = calls + 1
          return response
        end }
        local module = assert(loadfile(module_path))()
        local target = { host = "127.0.0.1", port = 1, protocol = "tcp", state = "open" }
        local function run()
          return module.action(target, {}).data
        end
        response.tls = { version = 772, cipher_suite = "TLS_AES_256_GCM_SHA384" }
        local tls = run()
        assert(tls.identity.observed.service == "https" and tls.assessment.observations.blocks == 0)
        response.tls = nil
        target.tls = true
        assert(run().identity.observed.service == "http")
        response.truncated = true
        local truncated = run()
        assert(truncated.reason.code == "incomplete_body" and truncated.assessment.observations == nil)
        response.truncated = false
        response.headers = { ["content-length"] = { tostring(#body + 1) } }
        local short = run()
        assert(short.reason.code == "incomplete_body" and short.assessment.observations == nil)
        assert(calls == 4)
        '''
        subprocess.run(["lua", "-", str(MODULE), str(HERE / "bitcoin-core-v29-regtest-genesis.json")],
                       input=script, text=True, check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
