#!/usr/bin/env python3
"""Loopback integration suite for scribe/tds-prelogin-build.lua against scribe-cli."""

import argparse
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import threading

CANONICAL_PRELOGIN_REQUEST = bytes([
    0x12, 0x01, 0x00, 0x2F, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x00, 0x1A, 0x00, 0x06,
    0x01, 0x00, 0x20, 0x00, 0x01,
    0x02, 0x00, 0x21, 0x00, 0x01,
    0x03, 0x00, 0x22, 0x00, 0x04,
    0x04, 0x00, 0x26, 0x00, 0x01,
    0xFF,
    0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
    0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00,
])


def build_prelogin_response(major, minor, build, subbuild=0, encryption=0x03, extra_opts=()):
    version_data = struct.pack(">BBH", major, minor, build) + struct.pack("<H", subbuild)
    opts = [
        (0x00, version_data),
        (0x01, bytes([encryption])),
        (0x02, b"\x00"),
        (0x03, b""),
        (0x04, b"\x00"),
    ]
    opts.extend(extra_opts)
    dir_len = len(opts) * 5 + 1
    offset = dir_len
    directory = bytearray()
    data = bytearray()
    for token, opt_data in opts:
        directory.extend(struct.pack(">BHH", token, offset, len(opt_data)))
        data.extend(opt_data)
        offset += len(opt_data)
    directory.append(0xFF)
    payload = bytes(directory) + bytes(data)
    total_len = 8 + len(payload)
    header = struct.pack(">BBHHBB", 0x04, 0x01, total_len, 0x0000, 0x01, 0x00)
    return header + payload


def run_case(scribe_cli, script_path, name, reply, *, host="127.0.0.1", service="ms-sql-s",
             product="Forged SQL Server 2005", expect_dial=True, expect_outcome="inconclusive",
             expect_reason=None, expect_finding=False, expect_release=None, expect_end_date=None,
             expect_esu_active=None, expect_tier=None, fragment=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(4)
    port = sock.getsockname()[1]

    state = {"connections": 0, "error": None}

    def serve():
        sock.settimeout(3.0 if expect_dial else 0.15)
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            if expect_dial:
                state["error"] = "expected TCP connection but none arrived"
            return
        state["connections"] += 1
        with conn:
            conn.settimeout(3.0)
            received = bytearray()
            while len(received) < len(CANONICAL_PRELOGIN_REQUEST):
                chunk = conn.recv(len(CANONICAL_PRELOGIN_REQUEST) - len(received))
                if not chunk:
                    break
                received.extend(chunk)
            if bytes(received) != CANONICAL_PRELOGIN_REQUEST:
                state["error"] = f"unexpected client PRELOGIN bytes: {received.hex()}"
                return
            if reply:
                if fragment and len(reply) > 6:
                    conn.sendall(reply[:3])
                    conn.sendall(reply[3:8])
                    conn.sendall(reply[8:])
                else:
                    conn.sendall(reply)
            conn.shutdown(socket.SHUT_WR)
            try:
                trailing = conn.recv(1)
            except ConnectionResetError:
                trailing = b""
            if trailing:
                state["error"] = f"client sent trailing bytes after PRELOGIN (Login7/TLS forbidden): {trailing.hex()}"

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    cmd = [
        str(scribe_cli),
        "--dialect", "sirius",
        "--script", str(script_path),
        "--host", host,
        "--ip", "127.0.0.1",
        "--port", str(port),
        "--protocol", "tcp",
        "--state", "open",
        "--service", service,
        "--product", product,
        "--args", json.dumps({"version": "10.0.1600", "observed_at": "2026-12-11T00:00:00Z"}),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    thread.join(timeout=4.0)
    sock.close()

    if proc.returncode != 0:
        raise AssertionError(f"[{name}] scribe-cli failed ({proc.returncode}): {proc.stderr}")
    if state["error"]:
        raise AssertionError(f"[{name}] loopback server error: {state['error']}")
    want_conns = 1 if expect_dial else 0
    if state["connections"] != want_conns:
        raise AssertionError(f"[{name}] connections={state['connections']}, want {want_conns}")

    result = json.loads(proc.stdout.strip())
    if not expect_dial and service == "http":
        if result["status"] != "skipped":
            raise AssertionError(f"[{name}] expected skipped status, got {result}")
        return

    if result["status"] != "completed" or result["verdict"] != "unknown":
        raise AssertionError(f"[{name}] unexpected status/verdict: {result}")
    data = result["output"]["data"]
    if data["outcome"] != expect_outcome:
        raise AssertionError(f"[{name}] outcome={data['outcome']!r}, want {expect_outcome!r} ({data})")
    if expect_reason and data["reason"] != expect_reason:
        raise AssertionError(f"[{name}] reason={data['reason']!r}, want {expect_reason!r} ({data})")

    findings = result["output"].get("findings") or []
    if not expect_finding:
        if findings:
            raise AssertionError(f"[{name}] expected zero findings, got {findings}")
        return
    if len(findings) != 1:
        raise AssertionError(f"[{name}] expected 1 finding, got {findings}")
    f = findings[0]
    meta = f["metadata"]
    assert f["id"] == "microsoft-sql-server-eol", f
    assert f["severity"] == "info", f
    assert meta["catalog_condition_id"] == "SCRIBE-TDS-PRELOGIN-BUILD-MICROSOFT-SQL-SERVER-EOL", meta
    assert meta["edition"] == "unknown", meta
    assert meta["paid_esu_entitlement_verified"] is False, meta
    assert meta["deployment_support_verified"] is False, meta
    assert meta["end_of_support_reached"] is True, meta
    if expect_release is not None:
        assert meta["release"] == expect_release, meta
    if expect_end_date is not None:
        assert meta["end_of_support_date"] == expect_end_date, meta
    if expect_esu_active is not None:
        assert meta["paid_esu_program_active"] is expect_esu_active, meta
    if expect_tier is not None:
        assert meta["support_tier"] == expect_tier, meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", type=Path, required=True)
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[3]
    script_path = root / "scribe/tds-prelogin-build.lua"
    manifest = json.loads((root / "scribe/manifest.json").read_text())
    entry = manifest["modules"]["tds-prelogin-build"]
    actual_sha = hashlib.sha256(script_path.read_bytes()).hexdigest()
    if entry["sha256"] != actual_sha:
        raise SystemExit(f"manifest sha256 mismatch: {entry['sha256']} != {actual_sha}")
    if entry["enabled_by_default"] is not False:
        raise SystemExit("tds-prelogin-build must not be enabled_by_default")

    cases = [
        ("SQL Server 2016 SP3 (fragmented, paid ESU active)",
         build_prelogin_response(13, 0, 6500),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_support_reached",
              expect_finding=True, expect_release="13.0-sp3", expect_end_date="2026-07-14",
              expect_esu_active=True, expect_tier="microsoft_fixed_lifecycle_extended_support",
              fragment=True)),
        ("SQL Server 2016 SP3 ACP (paid ESU active)",
         build_prelogin_response(13, 0, 7095, encryption=0x00),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_support_reached",
              expect_finding=True, expect_release="13.0-sp3-acp", expect_end_date="2026-07-14",
              expect_esu_active=True, expect_tier="microsoft_fixed_lifecycle_extended_support")),
        ("SQL Server 2016 SP2 (superseded SP, no ESU)",
         build_prelogin_response(13, 0, 5893),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_support_reached",
              expect_finding=True, expect_release="13.0-sp2", expect_end_date="2022-10-11",
              expect_esu_active=False, expect_tier="microsoft_fixed_lifecycle_service_pack")),
        ("SQL Server 2014 SP3 (paid ESU active)",
         build_prelogin_response(12, 0, 6449),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_support_reached",
              expect_finding=True, expect_release="12.0-sp3", expect_end_date="2024-07-09",
              expect_esu_active=True, expect_tier="microsoft_fixed_lifecycle_extended_support")),
        ("SQL Server 2012 SP4 (ESU ended)",
         build_prelogin_response(11, 0, 7512),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_support_reached",
              expect_finding=True, expect_release="11.0-sp4", expect_end_date="2022-07-12",
              expect_esu_active=False, expect_tier="microsoft_fixed_lifecycle_extended_support")),
        ("SQL Server 2017 (Extended Support active)",
         build_prelogin_response(14, 0, 3580),
         dict(expect_outcome="not_matched", expect_reason="extended_support_active")),
        ("SQL Server 2019 (Extended Support active)",
         build_prelogin_response(15, 0, 4520),
         dict(expect_outcome="not_matched", expect_reason="extended_support_active")),
        ("SQL Server 2022 (Mainstream Support active)",
         build_prelogin_response(16, 0, 4335),
         dict(expect_outcome="not_matched", expect_reason="mainstream_support_active")),
        ("SQL Server 2025 (Mainstream Support active)",
         build_prelogin_response(17, 0, 5075),
         dict(expect_outcome="not_matched", expect_reason="mainstream_support_active")),
        ("Azure SQL DB / MI 12.0.2000 collision",
         build_prelogin_response(12, 0, 2000),
         dict(expect_outcome="inconclusive", expect_reason="azure_sql_managed_version_collision")),
        ("Azure SQL Edge / Babelfish 15.0.2000 collision",
         build_prelogin_response(15, 0, 2000),
         dict(expect_outcome="inconclusive", expect_reason="azure_sql_edge_or_proxy_version_collision")),
        ("FEDAUTHREQUIRED managed service indicator",
         build_prelogin_response(13, 0, 6500, extra_opts=[(0x06, b"\x01")]),
         dict(expect_outcome="inconclusive", expect_reason="federated_auth_managed_service_indicator")),
        ("Non-zero subbuild",
         build_prelogin_response(13, 0, 6500, subbuild=3),
         dict(expect_outcome="inconclusive", expect_reason="non_zero_subbuild")),
        ("Unknown PRELOGIN option token",
         build_prelogin_response(13, 0, 6500, extra_opts=[(0x42, b"\x01")]),
         dict(expect_outcome="inconclusive", expect_reason="unrecognized_prelogin_option")),
        ("Unpublished gap build 13.0.6301 inside SQL Server 2016 SP3 range",
         build_prelogin_response(13, 0, 6301),
         dict(expect_outcome="inconclusive", expect_reason="build_outside_published_catalog")),
        ("Unpublished gap build 13.0.7001 inside SQL Server 2016 SP3 ACP range",
         build_prelogin_response(13, 0, 7001),
         dict(expect_outcome="inconclusive", expect_reason="build_outside_published_catalog")),
        ("Unpublished gap build 12.0.6025 inside SQL Server 2014 SP3 range",
         build_prelogin_response(12, 0, 6025),
         dict(expect_outcome="inconclusive", expect_reason="build_outside_published_catalog")),
        ("Unpublished gap build 11.0.7002 inside SQL Server 2012 SP4 range",
         build_prelogin_response(11, 0, 7002),
         dict(expect_outcome="inconclusive", expect_reason="build_outside_published_catalog")),
        ("Ambiguous catalog track 13.0.4202",
         build_prelogin_response(13, 0, 4202),
         dict(expect_outcome="inconclusive", expect_reason="ambiguous_track_in_catalog")),
        ("Ambiguous catalog track 10.50.2550",
         build_prelogin_response(10, 50, 2550),
         dict(expect_outcome="inconclusive", expect_reason="ambiguous_track_in_catalog")),
        ("Ambiguous catalog track 9.0.3077",
         build_prelogin_response(9, 0, 3077),
         dict(expect_outcome="inconclusive", expect_reason="ambiguous_track_in_catalog")),
        ("Uncorroborated SQL Server 2000 build 8.0.2039",
         build_prelogin_response(8, 0, 2039),
         dict(expect_outcome="inconclusive", expect_reason="build_outside_published_catalog")),
        ("Unpublished proxy/synthetic build",
         build_prelogin_response(13, 0, 9999),
         dict(expect_outcome="inconclusive", expect_reason="build_outside_published_catalog")),
        ("HTTP responder (malformed non-TDS)",
         b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
         dict(expect_outcome="inconclusive", expect_reason="prelogin_unavailable")),
        ("Truncated TDS response",
         build_prelogin_response(13, 0, 6500)[:-3],
         dict(expect_outcome="inconclusive", expect_reason="prelogin_unavailable")),
        ("Managed Azure SQL hostname excluded (zero dials)",
         build_prelogin_response(12, 0, 6449),
         dict(host="corp-prod.database.windows.net", expect_dial=False,
              expect_outcome="inconclusive", expect_reason="managed_cloud_endpoint_excluded")),
        ("Non-SQL service skipped (zero dials)",
         build_prelogin_response(12, 0, 6449),
         dict(service="http", expect_dial=False)),
    ]

    for name, reply, kwargs in cases:
        run_case(args.scribe_cli, script_path, name, reply, **kwargs)
        print(f"PASS: {name}")
    print(f"All {len(cases)} tds-prelogin-build CLI loopback checks passed.")


if __name__ == "__main__":
    main()
