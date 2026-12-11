#!/usr/bin/env python3
"""Verify reproducible composition and normal Scribe CLI behavior for certificate-chain.

Uses real loopback TLS servers with locally generated X.509 certificates (via openssl)
and asserts positive findings with typed metadata, negative/unknown controls, forged-input
rejection with zero wire connections, and dispatch guards.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest


FIXTURES = Path(__file__).resolve().parent
SCRIBE = FIXTURES.parents[1]
MODULE = SCRIBE / "certificate-chain.lua"
SPEC = FIXTURES / "certificate-chain.spec.lua"
CLI = os.environ.get("SCRIBE_CLI", "scribe")
OPENSSL = shutil.which("openssl")


def openssl_run(*args: str, cwd: Path) -> None:
    proc = subprocess.run([OPENSSL, *args], cwd=cwd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed: {proc.stderr}")


def cert_sha256(pem_path: Path) -> str:
    proc = subprocess.run(
        [OPENSSL, "x509", "-in", str(pem_path), "-outform", "DER"],
        capture_output=True, check=True,
    )
    return hashlib.sha256(proc.stdout).hexdigest()


def spki_sha256(pem_path: Path) -> str:
    pub = subprocess.run(
        [OPENSSL, "x509", "-in", str(pem_path), "-pubkey", "-noout"],
        capture_output=True, check=True,
    )
    der = subprocess.run(
        [OPENSSL, "pkey", "-pubin", "-outform", "DER"],
        input=pub.stdout, capture_output=True, check=True,
    )
    return hashlib.sha256(der.stdout).hexdigest()


class LoopbackTLSServer:
    """Minimal single-thread loopback TLS server that accepts handshakes and counts connections."""

    def __init__(self, certfile: Path, keyfile: Path) -> None:
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            self.ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        self.ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.05)
        self.host, self.port = self.sock.getsockname()
        self.connections = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            try:
                conn.settimeout(2.0)
                with self.ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    try:
                        tls_conn.recv(16)
                    except OSError:
                        pass
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=2)


class CertificateChainCLITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="cert-chain-cli-")
        cls.work = Path(cls.tmpdir.name)
        cls.has_openssl = OPENSSL is not None
        if cls.has_openssl:
            cls._build_fixtures()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmpdir.cleanup()

    @classmethod
    def _build_fixtures(cls) -> None:
        w = cls.work
        # 1. Root CA
        ca_conf = w / "ca.cnf"
        ca_conf.write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
            "[dn]\nCN=CLI Fixture Root CA\nO=Sirius Test\n"
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
            encoding="utf-8",
        )
        openssl_run(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "365", "-config", str(ca_conf),
            cwd=w,
        )
        cls.ca_pem = (w / "ca.crt").read_text(encoding="utf-8")
        cls.ca_sha = cert_sha256(w / "ca.crt")

        # 2. Valid trusted leaf (DNS: clean.example.test, valid 60 days)
        clean_ext = w / "clean.ext"
        clean_ext.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:clean.example.test\n",
            encoding="utf-8",
        )
        openssl_run(
            "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", "clean.key", "-out", "clean.csr", "-subj", "/CN=clean.example.test",
            cwd=w,
        )
        openssl_run(
            "x509", "-req", "-in", "clean.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "clean.crt", "-days", "60", "-sha256", "-extfile", str(clean_ext),
            cwd=w,
        )
        cls.clean_cert = w / "clean.crt"
        cls.clean_key = w / "clean.key"

        # 3. Broken self-signed 1024-bit RSA SHA-1 leaf with clientAuth EKU, CA=TRUE, no DNS SAN, and expired
        broken_conf = w / "broken.cnf"
        broken_conf.write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=v3_broken\nprompt=no\n"
            "[dn]\nCN=broken.example.test\n"
            "[v3_broken]\nbasicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,cRLSign\n"
            "extendedKeyUsage=clientAuth\n",
            encoding="utf-8",
        )
        # Create an already-expired cert via openssl ca (minimal local CA db)
        (w / "index.txt").write_text("", encoding="utf-8")
        (w / "serial").write_text("1000\n", encoding="utf-8")
        ca_db_conf = w / "ca_db.cnf"
        ca_db_conf.write_text(
            f"[ca]\ndefault_ca=CA_default\n"
            f"[CA_default]\ndir={w}\ndatabase={w / 'index.txt'}\nnew_certs_dir={w}\n"
            f"serial={w / 'serial'}\ndefault_md=sha1\npolicy=policy_any\n"
            f"unique_subject=no\nx509_extensions=v3_broken\n"
            f"[policy_any]\ncommonName=supplied\n"
            f"[v3_broken]\nbasicConstraints=critical,CA:TRUE\n"
            f"keyUsage=critical,cRLSign\nextendedKeyUsage=clientAuth\n",
            encoding="utf-8",
        )
        openssl_run(
            "req", "-new", "-newkey", "rsa:1024", "-nodes",
            "-keyout", "broken.key", "-out", "broken.csr", "-subj", "/CN=broken.example.test",
            cwd=w,
        )
        openssl_run(
            "x509", "-req", "-in", "broken.csr", "-signkey", "broken.key",
            "-out", "broken_self.crt", "-days", "1", "-sha1",
            cwd=w,
        )
        openssl_run(
            "ca", "-batch", "-config", str(ca_db_conf),
            "-cert", "broken_self.crt", "-keyfile", "broken.key",
            "-startdate", "20200101000000Z", "-enddate", "20210101000000Z",
            "-in", "broken.csr", "-out", "broken.crt",
            cwd=w,
        )
        cls.broken_cert = w / "broken.crt"
        cls.broken_key = w / "broken.key"
        cls.broken_sha = cert_sha256(cls.broken_cert)
        cls.broken_spki = spki_sha256(cls.broken_cert)

    def cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [CLI, "--dialect", "sirius", "--script", str(MODULE), *args],
            capture_output=True, text=True, timeout=15,
        )

    def test_reproducible_composition_check_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / MODULE.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring/compose.py"),
                 "--spec", str(SPEC), "--output", str(out)],
                check=True, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(MODULE.read_bytes(), out.read_bytes(), "scribe/certificate-chain.lua drifted from compose.py")

        manifest = json.loads((SCRIBE / "manifest.json").read_text(encoding="utf-8"))
        entry = manifest["modules"]["certificate-chain"]
        self.assertEqual(entry["sha256"], hashlib.sha256(MODULE.read_bytes()).hexdigest())
        self.assertEqual(entry["capabilities"], ["tls.certificate_chain"])
        self.assertIn("policy_args", entry)

        check = self.cli("--check")
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        listed = self.cli("--list-modules")
        self.assertEqual(listed.returncode, 0, listed.stdout + listed.stderr)
        descriptor, = map(json.loads, listed.stdout.splitlines())
        self.assertEqual(descriptor["match"], {"protocols": ["tcp"]})
        self.assertEqual(descriptor["warnings"], [])

    def test_positive_and_negative_live_tls_handshakes(self) -> None:
        if not self.has_openssl:
            self.skipTest("openssl unavailable")

        # Negative control: clean trusted cert with full policy -> 0 findings, verdict=unknown, outcome=not_matched
        clean_srv = LoopbackTLSServer(self.clean_cert, self.clean_key)
        try:
            proc = self.cli(
                "--host", "clean.example.test", "--ip", clean_srv.host, "--port", str(clean_srv.port),
                "--protocol", "tcp", "--state", "open", "--tls",
                "--product", "forged-expired-product", "--service", "https",
                "--args", json.dumps({
                    "policy_id": "cli-policy-v1",
                    "vantage_class": "scanner",
                    "trust_store_id": "cli-ca",
                    "trust_store_mode": "custom",
                    "trust_anchors_pem": self.ca_pem,
                    "renewal_window_days": 30,
                    "forbid_ca_leaf": True,
                    "max_validity_days": 398,
                    "validity_rule_revision": "cabf-398d",
                    "require_ordered_chain": True,
                    "forbid_extra_certificates": True,
                    "require_dns_san": True,
                }),
            )
        finally:
            clean_srv.close()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rec, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["verdict"], "unknown")
        self.assertEqual(clean_srv.connections, 1)
        out = rec["output"]
        self.assertFalse(out.get("findings"))
        self.assertEqual(out["data"]["assessment"]["outcome"], "not_matched")
        self.assertEqual(out["data"]["reason"]["code"], "no_conditions_matched")
        # Absent OCSP staple keeps revocation explicitly unknown
        self.assertIn("revoked", out["data"]["assessment"]["observations"]["unknown_conditions"])

        # Positive multi-condition test on broken cert
        broken_srv = LoopbackTLSServer(self.broken_cert, self.broken_key)
        try:
            proc = self.cli(
                "--host", "intended.example.test", "--ip", broken_srv.host, "--port", str(broken_srv.port),
                "--protocol", "tcp", "--state", "open", "--tls",
                "--args", json.dumps({
                    "policy_id": "cli-policy-v1",
                    "vantage_class": "external",
                    "trust_store_id": "cli-ca",
                    "trust_store_mode": "custom",
                    "trust_anchors_pem": self.ca_pem,
                    "forbid_ca_leaf": True,
                    "require_dns_san": True,
                    "known_shared_key_record_id": "invented-cli-record",
                    "blocked_leaf_spki_sha256": self.broken_spki,
                    "blocked_leaf_spki_revision": "org-spki-2026",
                }),
            )
            # Also verify trust_store_mode="none" suppresses trust-dependent findings (unknown)
            proc_no_trust = self.cli(
                "--host", "intended.example.test", "--ip", broken_srv.host, "--port", str(broken_srv.port),
                "--protocol", "tcp", "--state", "open", "--tls",
                "--args", json.dumps({"trust_store_mode": "none"}),
            )
        finally:
            broken_srv.close()

        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rec, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["verdict"], "vulnerable")
        by_id = {f["id"]: f for f in rec["output"]["findings"]}
        for fid in (
            "expired", "untrusted", "self-signed", "name-mismatch", "small-rsa",
            "weak-signature", "constraints", "wrong-eku", "ca-leaf",
            "san-required", "leaf-distrusted-spki",
        ):
            self.assertIn(fid, by_id, f"missing finding id {fid} in {list(by_id)}")
        # Invented known_shared_key_record_id without host-curated records MUST stay unknown (0 known-shared-key findings).
        self.assertNotIn("known-shared-key", by_id)
        obs = rec["output"]["data"]["assessment"]["observations"]
        self.assertEqual(obs["known_shared_key_status"], "no_trusted_records")
        self.assertIn("known-shared-key", obs["unknown_conditions"])

        # Check typed metadata (boolean, integer, nested leaf object)
        exp_meta = by_id["expired"]["metadata"]
        self.assertIs(exp_meta["expired"], True)
        self.assertIs(exp_meta["observation_complete"], True)
        self.assertIsInstance(exp_meta["observed_at_unix"], int)
        self.assertEqual(exp_meta["leaf"]["sha256"], self.broken_sha)
        self.assertEqual(by_id["small-rsa"]["metadata"]["rsa_bits"], 1024)
        self.assertIs(by_id["ca-leaf"]["metadata"]["policy_match"], True)
        self.assertEqual(by_id["ca-leaf"]["metadata"]["policy_id"], "cli-policy-v1")
        self.assertEqual(by_id["ca-leaf"]["metadata"]["vantage_class"], "external")

        # Trust-disabled run must keep untrusted/self-signed unknown
        rec_nt, = map(json.loads, proc_no_trust.stdout.splitlines())
        nt_ids = {f["id"] for f in rec_nt["output"].get("findings", [])}
        self.assertNotIn("untrusted", nt_ids)
        self.assertNotIn("self-signed", nt_ids)
        self.assertIn("untrusted", rec_nt["output"]["data"]["assessment"]["observations"]["unknown_conditions"])

    def test_plaintext_closed_forged_and_dispatch_controls(self) -> None:
        # Plaintext server -> unavailable / tls_handshake_failed, 0 findings
        plain = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        plain.bind(("127.0.0.1", 0))
        plain.listen(4)
        p_host, p_port = plain.getsockname()
        accepted = []

        def accept_plain() -> None:
            try:
                conn, _ = plain.accept()
                accepted.append(1)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=accept_plain, daemon=True)
        t.start()
        try:
            proc = self.cli(
                "--host", p_host, "--port", str(p_port), "--protocol", "tcp", "--state", "open",
            )
        finally:
            plain.close()
            t.join(timeout=2)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rec, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["verdict"], "unknown")
        self.assertFalse(rec["output"].get("findings"))
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "tls_handshake_failed")

        # Forged inventory args must fail before dialing (0 connections)
        sink = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sink.bind(("127.0.0.1", 0))
        sink.listen(4)
        sink.settimeout(0.05)
        s_host, s_port = sink.getsockname()
        hits = []
        stop = threading.Event()

        def watch_sink() -> None:
            while not stop.is_set():
                try:
                    c, _ = sink.accept()
                    hits.append(1)
                    c.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        wt = threading.Thread(target=watch_sink, daemon=True)
        wt.start()
        try:
            for bad_args in (
                {"certificate": {"issuer_dn": "CN=Forged", "not_after_unix": 1, "observed_at_unix": 2}},
                {"observed_at_unix": 2000000000},
                {"chain": ["forged"]},
                {"inventory": {"expired": True}},
                # Caller-supplied shared-key digest / invented provenance label rejected before dialing
                {"known_shared_key_sha256": "a" * 64, "known_shared_key_source": "made-up-advisory"},
                {"known_shared_keys": ["a" * 64], "known_shared_keys_revision": "r1"},
                # Conflicting scalar + list policy records rejected before dialing
                {
                    "distrusted_anchor_sha256": "a" * 64,
                    "distrusted_anchor_revision": "scalar-rev",
                    "distrusted_anchors": [{"sha256": "b" * 64}],
                    "distrusted_anchors_revision": "list-rev",
                },
                {
                    "blocked_leaf_spki_sha256": "a" * 64,
                    "blocked_leaf_spki_revision": "scalar-rev",
                    "distrusted_spki_sha256": ["b" * 64],
                    "distrusted_spki_revision": "list-rev",
                },
            ):
                proc = self.cli(
                    "--host", s_host, "--port", str(s_port), "--protocol", "tcp", "--state", "open",
                    "--args", json.dumps(bad_args),
                )
                self.assertNotEqual(proc.returncode, 0)
                rec, = map(json.loads, proc.stdout.splitlines())
                self.assertEqual(rec["status"], "error")
                self.assertEqual(rec["verdict"], "unknown")

            # Dispatch skips -> 0 connections
            for extra in (
                ["--args", '{"dispatch_mode":"disabled"}'],
                ["--args", '{"dispatch_mode":"identity-filtered"}'],
                ["--service", "ssh", "--args", '{"dispatch_mode":"identity-filtered"}'],
                ["--state", "closed"],
                ["--protocol", "udp"],
            ):
                proc = self.cli("--host", s_host, "--port", str(s_port), *extra)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                rec, = map(json.loads, proc.stdout.splitlines())
                self.assertEqual(rec["status"], "skipped")
                self.assertEqual(rec["verdict"], "unknown")
        finally:
            stop.set()
            sink.close()
            wt.join(timeout=2)
        self.assertEqual(len(hits), 0, "forged args or skipped dispatch unexpectedly dialed endpoint")


if __name__ == "__main__":
    unittest.main()
