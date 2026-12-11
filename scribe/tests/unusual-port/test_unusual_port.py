#!/usr/bin/env python3
"""Offline/loopback synthetic fixture regression suite for scribe/unusual-port.lua.

Exercises facts-only service-to-port comparison via --facts against ephemeral
127.0.0.1 TCP and UDP listeners, asserting exactly zero connections/packets in
every scenario. Supports SCRIBE_CLI (default ../scribe-cli) and optional
SCRIBE_CONFIDENCE_CLI overrides to exercise both runtime contracts in one run.
"""

from __future__ import annotations

import copy
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True

TEST_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[2]
SCRIPT_PATH = REPO_ROOT / "scribe" / "unusual-port.lua"
SPEC_PATH = TEST_DIR / "unusual-port.spec.lua"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
DEFAULT_BASELINE_CLI = REPO_ROOT.parent / "scribe-cli"

sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


class CountingTCPListener:
    """Ephemeral 127.0.0.1 TCP listener that must receive zero connections."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._connections = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    @property
    def connections(self) -> int:
        with self._lock:
            return self._connections

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._connections += 1
            try:
                conn.close()
            except OSError:
                pass


class CountingUDPListener:
    """Ephemeral 127.0.0.1 UDP listener that must receive zero datagrams."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._packets = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.1)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    @property
    def packets(self) -> int:
        with self._lock:
            return self._packets

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._packets += 1


def probe_exposes_confidence(cli_path: pathlib.Path) -> bool:
    """Independently check whether a scribe-cli build exposes target.confidence to Lua."""
    probe_lua = (
        "return { api_version = 1, action = function(target) "
        "return { verdict = 'unknown', data = { has_confidence = (target.confidence == 0.9) } } end }\n"
    )
    facts = [{"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "ssh", "confidence": 0.9, "state": "open"}]
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = pathlib.Path(tmpdir)
        script = tmp / "probe.lua"
        facts_file = tmp / "facts.json"
        script.write_text(probe_lua, encoding="utf-8")
        facts_file.write_text(json.dumps(facts), encoding="utf-8")
        proc = subprocess.run(
            [str(cli_path), "--dialect", "sirius", "--script", str(script), "--facts", str(facts_file)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"confidence probe failed on {cli_path}: {proc.stderr}")
        rec = json.loads(proc.stdout.strip().splitlines()[0])
        return bool(rec["output"]["data"]["has_confidence"])


class UnusualPortScribeTest(unittest.TestCase):
    tcp_listener: CountingTCPListener
    udp_listener: CountingUDPListener
    primary_cli: pathlib.Path
    baseline_cli: pathlib.Path | None = None
    confidence_cli: pathlib.Path | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.primary_cli = pathlib.Path(os.environ.get("SCRIBE_CLI", DEFAULT_BASELINE_CLI))
        if not cls.primary_cli.is_file():
            raise RuntimeError(f"scribe-cli not found at {cls.primary_cli}")

        if probe_exposes_confidence(cls.primary_cli):
            cls.confidence_cli = cls.primary_cli
            if DEFAULT_BASELINE_CLI.is_file() and DEFAULT_BASELINE_CLI.resolve() != cls.primary_cli.resolve():
                if not probe_exposes_confidence(DEFAULT_BASELINE_CLI):
                    cls.baseline_cli = DEFAULT_BASELINE_CLI
        else:
            cls.baseline_cli = cls.primary_cli
            env_conf = os.environ.get("SCRIBE_CONFIDENCE_CLI")
            if env_conf:
                conf_path = pathlib.Path(env_conf)
                if not conf_path.is_file():
                    raise RuntimeError(f"SCRIBE_CONFIDENCE_CLI not found at {conf_path}")
                if not probe_exposes_confidence(conf_path):
                    raise RuntimeError(f"SCRIBE_CONFIDENCE_CLI at {conf_path} does not expose target.confidence")
                cls.confidence_cli = conf_path

        cls.tcp_listener = CountingTCPListener()
        cls.udp_listener = CountingUDPListener()
        cls.tcp_listener.start()
        cls.udp_listener.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tcp_listener.stop()
        cls.udp_listener.stop()

    def tearDown(self) -> None:
        self.assert_zero_network_activity()

    def assert_zero_network_activity(self) -> None:
        self.assertEqual(self.tcp_listener.connections, 0, "TCP listener must receive exactly 0 connections")
        self.assertEqual(self.udp_listener.packets, 0, "UDP listener must receive exactly 0 datagrams")

    def run_cli(
        self,
        cli_path: pathlib.Path,
        extra_args: list[str],
        *,
        expect_rc: int = 0,
    ) -> tuple[str, str, list[dict]]:
        cmd = [str(cli_path), "--dialect", "sirius", "--script", str(SCRIPT_PATH), *extra_args]
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            expect_rc,
            f"unexpected rc={proc.returncode} for {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}",
        )
        records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assert_zero_network_activity()
        return proc.stdout, proc.stderr, records

    def run_facts(
        self,
        cli_path: pathlib.Path,
        facts: list[dict],
        *,
        script_args: dict | None = None,
        extra_cli: list[str] | None = None,
        expect_rc: int = 0,
    ) -> tuple[str, str, list[dict]]:
        with tempfile.TemporaryDirectory() as tmpdir:
            facts_file = pathlib.Path(tmpdir) / "facts.json"
            facts_file.write_text(json.dumps(facts), encoding="utf-8")
            cli = ["--facts", str(facts_file)]
            if script_args is not None:
                cli.extend(["--args", json.dumps(script_args)])
            if extra_cli:
                cli.extend(extra_cli)
            return self.run_cli(cli_path, cli, expect_rc=expect_rc)

    def assert_facts_only_invariants(self, rec: dict) -> dict:
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["verdict"], "unknown")
        out = rec["output"]
        self.assertEqual(out.get("findings", []), [])
        data = out["data"]
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["module"]["id"], "unusual-port")
        self.assertEqual(data["module"]["transport"], "any")
        self.assertEqual(
            data["io"],
            {
                "requests_attempted": 0,
                "requests_succeeded": 0,
                "requests_failed": 0,
                "bytes_received": 0,
                "max_requests": 0,
            },
        )
        observed = data["identity"]["observed"]
        self.assertEqual(observed["confidence"], "none")
        for forbidden_key in ("service", "product", "version", "signals"):
            self.assertNotIn(forbidden_key, observed)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        obs = assessment["observations"]
        self.assertEqual(obs["evidence_kind"], "facts_only_service_port_comparison")
        self.assertEqual(obs["mapping_version"], "sirius-common-ports-v1")
        self.assertEqual(obs["network_requests_sent"], 0)
        return obs

    def assert_no_leakage_outside_supplied_identity(
        self,
        rec: dict,
        stderr: str,
        forbidden_tokens: list[str],
    ) -> None:
        stripped = copy.deepcopy(rec)
        stripped.pop("target", None)
        out = stripped.get("output")
        if isinstance(out, dict):
            data = out.get("data")
            if isinstance(data, dict):
                ident = data.get("identity")
                if isinstance(ident, dict):
                    ident.pop("supplied", None)
        serialized = json.dumps(stripped, sort_keys=True) + "\n" + stderr
        for token in forbidden_tokens:
            self.assertNotIn(token, serialized, f"token {token!r} leaked outside supplied identity")

    def require_confidence_cli(self) -> pathlib.Path:
        if self.confidence_cli is None:
            self.skipTest("confidence-aware scribe-cli build is unavailable")
        return self.confidence_cli

    def require_baseline_cli(self) -> pathlib.Path:
        if self.baseline_cli is None:
            self.skipTest("baseline scribe-cli build lacking target.confidence is unavailable")
        return self.baseline_cli

    def test_01_byte_reproducibility_check_and_list_modules_both_builds(self) -> None:
        spec_text = SPEC_PATH.read_text(encoding="utf-8")
        spec_code = "\n".join(line for line in spec_text.splitlines() if not line.lstrip().startswith("--"))
        for forbidden_call in ("http_get", "http_head", "sirius.call", "socket", "io.open", "os.execute"):
            self.assertNotIn(forbidden_call, spec_code, f"facts-only spec code must not reference {forbidden_call!r}")

        composed = compose.compose_source(spec_text)
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(actual, composed, "scribe/unusual-port.lua must match compose.py byte-for-byte")
        self.assertIn('-- scribe: {"match":{"protocols":["tcp","udp"]}}', actual)
        self.assertIn('transport = "any"', actual)
        self.assertIn("capabilities = {}", actual)
        self.assertIn("max_requests = 0", actual)

        with tempfile.TemporaryDirectory() as tmpdir:
            rebuilt = pathlib.Path(tmpdir) / "rebuilt.lua"
            proc = subprocess.run(
                [sys.executable, str(AUTHORING_DIR / "compose.py"), "--spec", str(SPEC_PATH), "--output", str(rebuilt)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(rebuilt.read_bytes(), SCRIPT_PATH.read_bytes(), "compose.py CLI output must match byte-for-byte")

        builds: list[tuple[str, pathlib.Path]] = []
        if self.baseline_cli is not None:
            builds.append(("baseline", self.baseline_cli))
        if self.confidence_cli is not None:
            builds.append(("confidence-aware", self.confidence_cli))
        self.assertGreaterEqual(len(builds), 1)
        if self.baseline_cli is not None and self.confidence_cli is not None:
            self.assertEqual(len(builds), 2)

        for label, cli in builds:
            with self.subTest(build=label):
                _, _, check_recs = self.run_cli(cli, ["--check"])
                self.assertEqual(len(check_recs), 1)
                self.assertEqual(check_recs[0]["status"], "checked")

                _, _, list_recs = self.run_cli(cli, ["--list-modules"])
                self.assertEqual(len(list_recs), 1)
                self.assertEqual(list_recs[0]["dialect"], "sirius")
                self.assertEqual(list_recs[0]["match"], {"protocols": ["tcp", "udp"]})
                self.assertEqual(list_recs[0]["warnings"], [])

    def test_02_matching_differing_aliases_and_udp_with_confidence(self) -> None:
        cli = self.require_confidence_cli()
        cases = [
            # Matching TCP
            ("tcp_ssh_22", {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "ssh", ["ssh"], False, "canonical"),
            ("tcp_http_80", {"host": "127.0.0.1", "port": 80, "protocol": "tcp", "service": "http", "confidence": 0.8, "state": "open"}, "matches", "not_matched", "medium", "service_matches_mapping", "http", ["http"], False, "canonical"),
            ("tcp_https_443_tls_http", {"host": "127.0.0.1", "port": 443, "protocol": "tcp", "service": "http", "tls": True, "confidence": 0.85, "state": "open"}, "matches", "not_matched", "medium", "service_matches_mapping", "http", ["https", "http"], False, "canonical"),
            ("tcp_case_trim", {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "  SSH ", "confidence": 0.95, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "ssh", ["ssh"], False, "canonical"),
            # Differing TCP
            ("tcp_ssh_on_23", {"host": "127.0.0.1", "port": 23, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"}, "differs", "observed", "high", "service_differs_from_mapping", "ssh", ["telnet"], False, "canonical"),
            ("tcp_https_on_80", {"host": "127.0.0.1", "port": 80, "protocol": "tcp", "service": "https", "confidence": 0.9, "state": "open"}, "differs", "observed", "high", "service_differs_from_mapping", "https", ["http"], False, "canonical"),
            ("tcp_http_on_22", {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "http", "confidence": 0.75, "state": "open"}, "differs", "observed", "medium", "service_differs_from_mapping", "http", ["ssh"], False, "canonical"),
            # Aliases (matching + differing)
            ("alias_www_http_80", {"host": "127.0.0.1", "port": 80, "protocol": "tcp", "service": "www-http", "confidence": 0.9, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "http", ["http"], True, "alias"),
            ("alias_ssl_http_443", {"host": "127.0.0.1", "port": 443, "protocol": "tcp", "service": "ssl/http", "confidence": 0.95, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "https", ["https", "http"], True, "alias"),
            ("alias_microsoft_ds_445", {"host": "127.0.0.1", "port": 445, "protocol": "tcp", "service": "microsoft-ds", "confidence": 0.9, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "smb", ["smb"], True, "alias"),
            ("alias_netbios_ssn_445", {"host": "127.0.0.1", "port": 445, "protocol": "tcp", "service": "netbios-ssn", "confidence": 0.9, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "smb", ["smb"], True, "alias"),
            ("alias_submission_587", {"host": "127.0.0.1", "port": 587, "protocol": "tcp", "service": "submission", "confidence": 0.85, "state": "open"}, "matches", "not_matched", "medium", "service_matches_mapping", "smtp", ["smtp"], True, "alias"),
            ("alias_ldapssl_636", {"host": "127.0.0.1", "port": 636, "protocol": "tcp", "service": "ldapssl", "confidence": 0.9, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "ldaps", ["ldaps", "ldap"], True, "alias"),
            ("alias_auth_113", {"host": "127.0.0.1", "port": 113, "protocol": "tcp", "service": "auth", "confidence": 0.9, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "ident", ["ident"], True, "alias"),
            ("alias_globalcatldap_3268", {"host": "127.0.0.1", "port": 3268, "protocol": "tcp", "service": "globalcatldap", "confidence": 0.9, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "ldap", ["ldap"], True, "alias"),
            ("alias_postgres_5432", {"host": "127.0.0.1", "port": 5432, "protocol": "tcp", "service": "postgres", "confidence": 0.92, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "postgresql", ["postgresql"], True, "alias"),
            ("alias_diff_www_on_22", {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "www-http", "confidence": 0.92, "state": "open"}, "differs", "observed", "high", "service_differs_from_mapping", "http", ["ssh"], True, "alias"),
            # UDP matching, aliases, and differing
            ("udp_dns_53", {"host": "127.0.0.1", "port": 53, "protocol": "udp", "service": "dns", "confidence": 0.95, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "dns", ["dns"], False, "canonical"),
            ("udp_domain_53_alias", {"host": "127.0.0.1", "port": 53, "protocol": "udp", "service": "domain", "confidence": 0.8, "state": "open"}, "matches", "not_matched", "medium", "service_matches_mapping", "dns", ["dns"], True, "alias"),
            ("udp_zeroconf_5353_alias", {"host": "127.0.0.1", "port": 5353, "protocol": "udp", "service": "zeroconf", "confidence": 0.9, "state": "open"}, "matches", "not_matched", "high", "service_matches_mapping", "mdns", ["mdns"], True, "alias"),
            ("udp_ike_500_alias", {"host": "127.0.0.1", "port": 500, "protocol": "udp", "service": "ike", "confidence": 0.85, "state": "open"}, "matches", "not_matched", "medium", "service_matches_mapping", "isakmp", ["isakmp"], True, "alias"),
            ("udp_ntp_on_53_differs", {"host": "127.0.0.1", "port": 53, "protocol": "udp", "service": "ntp", "confidence": 0.95, "state": "open"}, "differs", "observed", "high", "service_differs_from_mapping", "ntp", ["dns"], False, "canonical"),
            ("udp_snmp_on_123_differs", {"host": "127.0.0.1", "port": 123, "protocol": "udp", "service": "snmp", "confidence": 0.8, "state": "open"}, "differs", "observed", "medium", "service_differs_from_mapping", "snmp", ["ntp"], False, "canonical"),
        ]
        for label, fact, exp_comp, exp_outcome, exp_conf, exp_reason, exp_canon, exp_expected, exp_alias, exp_svc_status in cases:
            with self.subTest(case=label):
                _, stderr, recs = self.run_facts(cli, [fact])
                self.assertEqual(len(recs), 1)
                rec = recs[0]
                obs = self.assert_facts_only_invariants(rec)
                data = rec["output"]["data"]
                self.assertEqual(obs["comparison"], exp_comp)
                self.assertEqual(data["assessment"]["outcome"], exp_outcome)
                self.assertEqual(data["assessment"]["confidence"], exp_conf)
                self.assertEqual(data["reason"]["code"], exp_reason)
                self.assertEqual(obs["canonical_service"], exp_canon)
                self.assertEqual(obs["expected_services"], exp_expected)
                self.assertEqual(obs["alias_applied"], exp_alias)
                self.assertEqual(obs["service_status"], exp_svc_status)
                self.assertEqual(obs["confidence_status"], "strong")
                self.assertAlmostEqual(data["identity"]["supplied"]["confidence"], fact["confidence"])
                self.assertEqual(stderr, "")

    def test_dhcp_client_and_server_labels(self) -> None:
        cli = self.require_confidence_cli()
        for label, expected_port in (("bootps", 67), ("dhcps", 67), ("bootpc", 68), ("dhcpc", 68)):
            for port in (67, 68):
                with self.subTest(label=label, port=port):
                    fact = {"host": "127.0.0.1", "protocol": "udp", "port": port,
                            "service": label, "confidence": 0.9, "state": "open"}
                    _, _, records = self.run_facts(cli, [fact])
                    observation = self.assert_facts_only_invariants(records[0])
                    self.assertEqual(observation["comparison"], "matches" if port == expected_port else "differs")

    def test_03_inconclusive_missing_unknown_weak_unmapped_and_no_leakage(self) -> None:
        cli = self.require_confidence_cli()
        secret_svc = "custom-SECRET-daemon-999"
        secret_prod = "SECRET_PRODUCT_XYZ"
        secret_ver = "9.9.9-SECRET_VER"

        cases = [
            # Missing / unknown / unrecognized service
            ("missing_empty", {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "", "confidence": 0.95, "state": "open"}, "service_missing", "missing", True, None),
            ("missing_spaces", {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "   ", "confidence": 0.95, "state": "open"}, "service_missing", "missing", True, None),
            ("unknown_label", {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "unknown", "confidence": 0.95, "state": "open"}, "service_unknown", "unknown", True, None),
            ("unrecognized_secret", {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": secret_svc, "product": secret_prod, "version": secret_ver, "confidence": 0.99, "state": "open"}, "service_unrecognized", "unrecognized", True, None),
            # Unmapped high ports + cross-transport unmapped + active ephemeral listeners
            ("unmapped_high_tcp", {"host": "127.0.0.1", "port": 31337, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"}, "port_unmapped", "canonical", False, "ssh"),
            ("unmapped_high_udp", {"host": "127.0.0.1", "port": 54321, "protocol": "udp", "service": "dns", "confidence": 0.95, "state": "open"}, "port_unmapped", "canonical", False, "dns"),
            ("unmapped_tcp_123", {"host": "127.0.0.1", "port": 123, "protocol": "tcp", "service": "ntp", "confidence": 0.95, "state": "open"}, "port_unmapped", "canonical", False, "ntp"),
            ("unmapped_udp_22", {"host": "127.0.0.1", "port": 22, "protocol": "udp", "service": "ssh", "confidence": 0.95, "state": "open"}, "port_unmapped", "canonical", False, "ssh"),
            ("ephemeral_tcp_listener", {"host": "127.0.0.1", "port": self.tcp_listener.port, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"}, "port_unmapped", "canonical", False, "ssh"),
            ("ephemeral_udp_listener", {"host": "127.0.0.1", "port": self.udp_listener.port, "protocol": "udp", "service": "dns", "confidence": 0.95, "state": "open"}, "port_unmapped", "canonical", False, "dns"),
            # Missing / weak confidence on differing mapped port
            ("confidence_omitted", {"host": "127.0.0.1", "port": 23, "protocol": "tcp", "service": "ssh", "state": "open"}, "confidence_missing", "canonical", True, "ssh"),
            ("confidence_zero", {"host": "127.0.0.1", "port": 23, "protocol": "tcp", "service": "ssh", "confidence": 0, "state": "open"}, "confidence_missing", "canonical", True, "ssh"),
            ("confidence_weak_03", {"host": "127.0.0.1", "port": 23, "protocol": "tcp", "service": "ssh", "confidence": 0.3, "state": "open"}, "confidence_weak", "canonical", True, "ssh"),
            ("confidence_weak_069", {"host": "127.0.0.1", "port": 23, "protocol": "tcp", "service": "ssh", "confidence": 0.69, "state": "open"}, "confidence_weak", "canonical", True, "ssh"),
        ]
        for label, fact, exp_reason, exp_svc_status, exp_mapped, exp_canon in cases:
            with self.subTest(case=label):
                _, stderr, recs = self.run_facts(cli, [fact])
                self.assertEqual(len(recs), 1)
                rec = recs[0]
                obs = self.assert_facts_only_invariants(rec)
                data = rec["output"]["data"]
                self.assertEqual(obs["comparison"], "inconclusive")
                self.assertEqual(data["assessment"]["outcome"], "inconclusive")
                self.assertEqual(data["assessment"]["confidence"], "none")
                self.assertEqual(data["reason"]["code"], exp_reason)
                self.assertEqual(obs["service_status"], exp_svc_status)
                self.assertEqual(obs["port_mapped"], exp_mapped)
                if exp_canon is None:
                    self.assertNotIn("canonical_service", obs)
                else:
                    self.assertEqual(obs["canonical_service"], exp_canon)
                if not exp_mapped:
                    self.assertNotIn("expected_services", obs)
                self.assert_no_leakage_outside_supplied_identity(rec, stderr, [secret_svc, secret_prod, secret_ver])

        # Boundary: confidence == 0.7 establishes comparison (medium); 0.9 establishes high
        for score, exp_conf in ((0.7, "medium"), (0.89, "medium"), (0.9, "high"), (1.0, "high")):
            with self.subTest(boundary_score=score):
                _, _, recs = self.run_facts(
                    cli,
                    [{"host": "127.0.0.1", "port": 23, "protocol": "tcp", "service": "ssh", "confidence": score, "state": "open"}],
                )
                obs = self.assert_facts_only_invariants(recs[0])
                self.assertEqual(obs["comparison"], "differs")
                self.assertEqual(recs[0]["output"]["data"]["assessment"]["outcome"], "observed")
                self.assertEqual(recs[0]["output"]["data"]["assessment"]["confidence"], exp_conf)

    def test_04_baseline_cli_graceful_degradation(self) -> None:
        cli = self.require_baseline_cli()
        secret_svc = "baseline-SECRET-svc"
        facts = [
            {"host": "127.0.0.1", "port": 23, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"},
            {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"},
            {"host": "127.0.0.1", "port": 53, "protocol": "udp", "service": "ntp", "confidence": 0.95, "state": "open"},
            {"host": "127.0.0.1", "port": self.tcp_listener.port, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"},
            {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": secret_svc, "confidence": 0.95, "state": "open"},
            {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "", "state": "open"},
        ]
        _, stderr, recs = self.run_facts(cli, facts)
        self.assertEqual(len(recs), len(facts))
        by_key = {(r["target"]["protocol"], r["target"]["port"], r["target"].get("service", "")): r for r in recs}

        # Mapped + recognized rows degrade to confidence_unavailable (never falsely asserting differs/matches)
        for proto, port, svc in (("tcp", 23, "ssh"), ("tcp", 22, "ssh"), ("udp", 53, "ntp")):
            r = by_key[(proto, port, svc)]
            obs = self.assert_facts_only_invariants(r)
            self.assertEqual(obs["comparison"], "inconclusive")
            self.assertEqual(obs["confidence_status"], "unavailable")
            self.assertEqual(r["output"]["data"]["assessment"]["outcome"], "inconclusive")
            self.assertEqual(r["output"]["data"]["reason"]["code"], "confidence_unavailable")
            self.assertNotIn("confidence", r["output"]["data"]["identity"]["supplied"])

        # Unmapped, unrecognized, missing still classify before confidence check
        self.assertEqual(
            by_key[("tcp", self.tcp_listener.port, "ssh")]["output"]["data"]["reason"]["code"],
            "port_unmapped",
        )
        unrec = by_key[("tcp", 22, secret_svc)]
        self.assertEqual(unrec["output"]["data"]["reason"]["code"], "service_unrecognized")
        self.assert_no_leakage_outside_supplied_identity(unrec, stderr, [secret_svc])
        self.assertEqual(by_key[("tcp", 22, "")]["output"]["data"]["reason"]["code"], "service_missing")

    def test_05_shared_controls_skipped_and_invalid_args(self) -> None:
        builds: list[tuple[str, pathlib.Path]] = []
        if self.baseline_cli is not None:
            builds.append(("baseline", self.baseline_cli))
        if self.confidence_cli is not None:
            builds.append(("confidence-aware", self.confidence_cli))
        self.assertGreaterEqual(len(builds), 1)

        target_tcp = {"host": "127.0.0.1", "port": self.tcp_listener.port, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"}
        target_diff = {"host": "127.0.0.1", "port": 23, "protocol": "tcp", "service": "ssh", "product": "openssh", "confidence": 0.95, "state": "open"}
        target_unrec = {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "custom-unlisted", "confidence": 0.95, "state": "open"}

        for build_label, cli in builds:
            with self.subTest(build=build_label):
                # 1. dispatch_mode = "disabled" -> skipped, 0 connections
                _, _, recs = self.run_facts(cli, [target_tcp, target_diff], script_args={"dispatch_mode": "disabled"})
                self.assertEqual(len(recs), 2)
                for rec in recs:
                    self.assertEqual(rec["status"], "skipped")
                    self.assertIn("code=dispatch_disabled", rec["output"].get("logs", ""))

                # 2. dispatch_mode = "identity-filtered": allows known services/aliases, skips missing/unknown/unrecognized
                _, _, recs = self.run_facts(
                    cli,
                    [
                        target_diff,
                        {"host": "127.0.0.1", "port": 53, "protocol": "udp", "service": "domain", "confidence": 0.9, "state": "open"},
                        {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "", "confidence": 0.95, "state": "open"},
                        {"host": "127.0.0.1", "port": 22, "protocol": "tcp", "service": "unknown", "confidence": 0.95, "state": "open"},
                        target_unrec,
                    ],
                    script_args={"dispatch_mode": "identity-filtered"},
                )
                by_svc = {r["target"].get("service", ""): r for r in recs}
                self.assertEqual(by_svc["ssh"]["status"], "completed")
                self.assertEqual(by_svc["ssh"]["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")
                self.assertEqual(by_svc["domain"]["status"], "completed")
                for skipped_svc in ("", "unknown", "custom-unlisted"):
                    self.assertEqual(by_svc[skipped_svc]["status"], "skipped")

                # 3. Optional skip_conflicting_product_at and --strict-identification remain usable
                _, _, recs = self.run_facts(
                    cli,
                    [target_diff],
                    script_args={"skip_conflicting_product_at": 0.9},
                    extra_cli=["--strict-identification"],
                )
                self.assertEqual(recs[0]["status"], "completed")
                self.assert_facts_only_invariants(recs[0])

                # 4. Non-runnable states & port 0 -> skipped/excluded, 0 connections
                skip_facts = [
                    {"host": "127.0.0.1", "port": self.tcp_listener.port, "protocol": "tcp", "service": "ssh", "state": "closed"},
                    {"host": "127.0.0.1", "port": self.tcp_listener.port, "protocol": "tcp", "service": "ssh", "state": "filtered"},
                    {"host": "127.0.0.1", "port": self.tcp_listener.port, "protocol": "tcp", "service": "ssh", "state": "closed|filtered"},
                    {"host": "127.0.0.1", "port": 0, "protocol": "tcp", "service": "ssh", "state": "open"},
                ]
                _, _, recs = self.run_facts(cli, skip_facts)
                self.assertEqual(len(recs), len(skip_facts))
                for rec in recs:
                    self.assertIn(rec["status"], ("skipped", "excluded"))

                # 5. Invalid arguments -> error, 0 connections, no secret leakage
                for label, bad_args in (
                    ("unknown_key", {"services_file": "/etc/SECRET_SERVICES_ARG"}),
                    ("network_arg", {"probe": True, "url": "http://127.0.0.1/SECRET_URL"}),
                    ("bad_mode", {"dispatch_mode": "invalid-mode"}),
                    ("bad_cutoff_zero", {"skip_conflicting_product_at": 0}),
                    ("bad_cutoff_high", {"skip_conflicting_product_at": 1.5}),
                ):
                    with self.subTest(build=build_label, bad_arg=label):
                        stdout, stderr, recs = self.run_facts(cli, [target_tcp], script_args=bad_args, expect_rc=1)
                        self.assertEqual(len(recs), 1)
                        self.assertEqual(recs[0]["status"], "error")
                        self.assertNotIn("SECRET_SERVICES_ARG", stdout + stderr)
                        self.assertNotIn("SECRET_URL", stdout + stderr)

    def test_06_row_and_host_isolation_in_multi_row_facts_batch(self) -> None:
        cli = self.require_confidence_cli()
        secret_svc = "isolated-SECRET-svc"
        batch = [
            {"host": "192.0.2.10", "port": 23, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"},
            {"host": "192.0.2.10", "port": 22, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "open"},
            {"host": "192.0.2.10", "port": 23, "protocol": "tcp", "service": "ssh", "confidence": 0.3, "state": "open"},
            {"host": "192.0.2.20", "port": 53, "protocol": "udp", "service": "ntp", "confidence": 0.9, "state": "open"},
            {"host": "192.0.2.20", "port": 53, "protocol": "udp", "service": "domain", "confidence": 0.9, "state": "open"},
            {"host": "192.0.2.20", "port": 22, "protocol": "tcp", "service": secret_svc, "confidence": 0.99, "state": "open"},
            {"host": "127.0.0.1", "port": self.tcp_listener.port, "protocol": "tcp", "service": "http", "confidence": 0.95, "state": "open"},
            {"host": "127.0.0.1", "port": self.udp_listener.port, "protocol": "udp", "service": "dns", "confidence": 0.95, "state": "open"},
            {"host": "192.0.2.30", "port": 80, "protocol": "tcp", "service": "ssh", "confidence": 0.95, "state": "closed"},
        ]

        _, batch_stderr, batch_recs = self.run_facts(cli, batch)
        self.assertEqual(len(batch_recs), len(batch))

        def row_key(t: dict) -> tuple:
            return (
                t.get("host", ""),
                t.get("protocol", ""),
                t.get("port", 0),
                t.get("service", ""),
                t.get("confidence", 0),
                t.get("state", ""),
            )

        batch_by_key = {row_key(r["target"]): r for r in batch_recs}
        self.assertEqual(len(batch_by_key), len(batch))

        # Every row in the batch must match executing that single row alone (zero cross-row/cross-host bleed)
        for fact in batch:
            _, single_stderr, single_recs = self.run_facts(cli, [fact])
            self.assertEqual(len(single_recs), 1)
            single = single_recs[0]
            batched = batch_by_key[row_key(fact)]
            self.assertEqual(batched["status"], single["status"])
            self.assertEqual(batched.get("verdict"), single.get("verdict"))
            if single["status"] == "completed":
                self.assertEqual(batched["output"]["data"], single["output"]["data"])
                self.assert_facts_only_invariants(batched)
            self.assert_no_leakage_outside_supplied_identity(batched, batch_stderr + single_stderr, [secret_svc])


if __name__ == "__main__":
    unittest.main(verbosity=2)
