#!/usr/bin/env python3
"""Loopback integration suite for scribe/virtualization-public-build.lua against scribe-cli."""

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import threading

CANONICAL_REQUEST = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"'
    ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
    '<soapenv:Body>'
    '<RetrieveServiceContent xmlns="urn:vim25">'
    '<_this type="ServiceInstance">ServiceInstance</_this>'
    '</RetrieveServiceContent>'
    '</soapenv:Body>'
    '</soapenv:Envelope>'
).encode("utf-8")


def build_about_xml(
    *,
    name="VMware ESXi",
    full_name=None,
    vendor="VMware, Inc.",
    version="7.0.3",
    build="24784741",
    os_type="vmnix-x86",
    product_line_id="embeddedEsx",
    api_type="HostAgent",
    api_version="7.0.3.0",
    license_product_name="VMware ESX Server",
    license_product_version="7.0",
    instance_uuid=None,
    extra_about_xml="",
    vim_ns="urn:vim25",
    include_about=True,
):
    if full_name is None:
        full_name = f"{name} {version} build-{build}"
    about_fields = [
        f"<name>{name}</name>",
        f"<fullName>{full_name}</fullName>",
        f"<vendor>{vendor}</vendor>",
        f"<version>{version}</version>",
        f"<build>{build}</build>",
        "<localeVersion>INTL</localeVersion>",
        "<localeBuild>000</localeBuild>",
        f"<osType>{os_type}</osType>",
        f"<productLineId>{product_line_id}</productLineId>",
        f"<apiType>{api_type}</apiType>",
        f"<apiVersion>{api_version}</apiVersion>",
    ]
    if instance_uuid is not None:
        about_fields.append(f"<instanceUuid>{instance_uuid}</instanceUuid>")
    if license_product_name is not None:
        about_fields.append(f"<licenseProductName>{license_product_name}</licenseProductName>")
    if license_product_version is not None:
        about_fields.append(f"<licenseProductVersion>{license_product_version}</licenseProductVersion>")
    if extra_about_xml:
        about_fields.append(extra_about_xml)

    about_block = "<about>" + "".join(about_fields) + "</about>" if include_about else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soapenv:Body>"
        f'<RetrieveServiceContentResponse xmlns="{vim_ns}">'
        "<returnval>"
        '<rootFolder type="Folder">ha-folder-root</rootFolder>'
        '<propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector>'
        f"{about_block}"
        '<sessionManager type="SessionManager">ha-sessionmgr</sessionManager>'
        "</returnval>"
        "</RetrieveServiceContentResponse>"
        "</soapenv:Body>"
        "</soapenv:Envelope>"
    ).encode("utf-8")


def run_case(
    scribe_cli,
    script_path,
    name,
    response_body,
    *,
    status=200,
    content_type="text/xml; charset=utf-8",
    extra_headers=None,
    args_obj=None,
    service="http",
    product="Forged VMware ESXi 6.5.0",
    expect_requests=1,
    expect_outcome="inconclusive",
    expect_reason=None,
    expect_finding=False,
    expect_release=None,
    expect_end_date=None,
    expect_published=None,
    expect_phase=None,
    expect_tg_ended=None,
    expect_ext_build=None,
):
    if args_obj is None:
        args_obj = {"service_role": "esxi-host-management"}

    state = {"requests": 0, "error": None}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_POST(self):
            state["requests"] += 1
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            if self.path != "/sdk":
                state["error"] = f"unexpected path {self.path!r}"
            elif self.headers.get("SOAPAction") != "urn:vim25/5.0":
                state["error"] = f"unexpected SOAPAction {self.headers.get('SOAPAction')!r}"
            elif self.headers.get("Authorization") or self.headers.get("Cookie"):
                state["error"] = "unexpected Authorization or Cookie header"
            elif body != CANONICAL_REQUEST:
                state["error"] = f"unexpected SOAP request body: {body!r}"

            self.send_response(status)
            if content_type is not None:
                self.send_header("Content-Type", content_type)
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)

        def do_GET(self):
            state["requests"] += 1
            state["error"] = f"unexpected GET request to {self.path!r}"
            self.send_response(405)
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        cmd = [
            str(scribe_cli),
            "--dialect", "sirius",
            "--script", str(script_path),
            "--host", "127.0.0.1",
            "--port", str(port),
            "--protocol", "tcp",
            "--service", service,
            "--product", product,
            "--args", json.dumps(args_obj),
            "--timeout", "5s",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"{name}: scribe-cli exited {proc.returncode}: {proc.stderr}")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    if state["error"]:
        raise AssertionError(f"{name}: server error: {state['error']}")
    if state["requests"] != expect_requests:
        raise AssertionError(f"{name}: expected {expect_requests} HTTP requests, got {state['requests']}")

    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if len(lines) != 1:
        raise AssertionError(f"{name}: expected 1 JSONL line, got {len(lines)}: {proc.stdout}")
    record = json.loads(lines[0])
    if record["status"] != "completed":
        raise AssertionError(f"{name}: expected status=completed, got {record}")

    output = record["output"]
    data = output.get("data", {})
    findings = output.get("findings") or []

    if data.get("outcome") != expect_outcome:
        raise AssertionError(f"{name}: expected outcome={expect_outcome}, got {data}")
    if expect_reason is not None and data.get("reason") != expect_reason:
        raise AssertionError(f"{name}: expected reason={expect_reason}, got {data}")
    if bool(findings) != expect_finding:
        raise AssertionError(f"{name}: expected finding={expect_finding}, got {findings}")

    if expect_finding:
        if len(findings) != 1:
            raise AssertionError(f"{name}: expected 1 finding, got {len(findings)}")
        f = findings[0]
        if f["id"] != "vmware-esxi-eol" or f["severity"] != "info":
            raise AssertionError(f"{name}: unexpected finding identity/severity: {f}")
        meta = f["metadata"]
        assert meta["catalog_condition_id"] == "SCRIBE-VIRTUALIZATION-PUBLIC-BUILD-VMWARE-ESXI-EOL"
        assert meta["product"] == "VMware ESXi"
        assert meta["product_line_id"] == "embeddedEsx"
        assert meta["api_type"] == "HostAgent"
        assert meta["os_type"] == "vmnix-x86"
        assert meta["service_role"] == "esxi-host-management"
        assert meta["edition"] == "unknown"
        assert meta["extended_support_entitlement_verified"] is False
        assert meta["deployment_support_verified"] is False
        assert meta["technical_guidance_includes_security_patches"] is False
        assert meta["security_support_ended"] is True
        if expect_release is not None:
            assert meta["release"] == expect_release, f"{name}: release={meta['release']}"
        if expect_end_date is not None:
            assert meta["end_of_support_date"] == expect_end_date, f"{name}: end={meta['end_of_support_date']}"
        if expect_published is not None:
            assert meta["build_published_date"] == expect_published, f"{name}: published={meta['build_published_date']}"
        if expect_phase is not None:
            assert meta["lifecycle_phase"] == expect_phase, f"{name}: phase={meta['lifecycle_phase']}"
        if expect_tg_ended is not None:
            assert meta.get("technical_guidance_ended") is expect_tg_ended, f"{name}: tg_ended={meta.get('technical_guidance_ended')}"
        if expect_ext_build is not None:
            assert meta["extended_support_build_observed"] is expect_ext_build, f"{name}: ext_build={meta['extended_support_build_observed']}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", required=True, type=Path)
    cli = parser.parse_args().scribe_cli.resolve()

    root = Path(__file__).resolve().parents[3]
    script_path = root / "scribe/virtualization-public-build.lua"
    manifest = json.loads((root / "scribe/manifest.json").read_text())
    entry = manifest["modules"]["virtualization-public-build"]
    actual_sha = hashlib.sha256(script_path.read_bytes()).hexdigest()
    assert entry["sha256"] == actual_sha, f"manifest SHA-256 mismatch: {entry['sha256']} != {actual_sha}"
    assert entry["enabled_by_default"] is False
    assert entry["capabilities"] == ["vmware.about"]

    soap_fault = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soapenv:Body><soapenv:Fault>"
        "<faultcode>ServerFaultCode</faultcode>"
        "<faultstring>InvalidRequest</faultstring>"
        "</soapenv:Fault></soapenv:Body></soapenv:Envelope>"
    ).encode("utf-8")

    cases = [
        # --- Positive EOL cases (officially corroborated builds) ---
        ("esxi_7_0_u3w_past_eogs_in_legacy_tg", build_about_xml(version="7.0.3", build="24784741", api_version="7.0.3.0", license_product_version="7.0"),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_security_support_reached", expect_finding=True,
              expect_release="7.0", expect_end_date="2025-10-02", expect_published="2025-07-15",
              expect_phase="technical_guidance_no_security_patches", expect_tg_ended=False, expect_ext_build=False)),
        ("esxi_7_0_u1_past_eogs", build_about_xml(version="7.0.1", build="16850804", api_version="7.0.1.0", license_product_version="7.0"),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_security_support_reached", expect_finding=True,
              expect_release="7.0", expect_end_date="2025-10-02", expect_published="2020-10-06",
              expect_phase="technical_guidance_no_security_patches", expect_tg_ended=False, expect_ext_build=False)),
        ("esxi_6_7_p08_eosl", build_about_xml(version="6.7.0", build="20497097", api_version="6.7.3", license_product_version="6.0"),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_security_support_reached", expect_finding=True,
              expect_release="6.7", expect_end_date="2022-10-15", expect_published="2022-10-06",
              expect_phase="end_of_service_life", expect_tg_ended=True, expect_ext_build=False)),
        ("esxi_6_7_extended_support_patch_2024", build_about_xml(version="6.7.0", build="23084122", api_version="6.7.3", license_product_version="6.0"),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_security_support_reached", expect_finding=True,
              expect_release="6.7", expect_end_date="2022-10-15", expect_published="2024-03-05",
              expect_phase="end_of_service_life", expect_tg_ended=True, expect_ext_build=True)),
        ("esxi_6_5_extended_support_patch_2024", build_about_xml(version="6.5.0", build="23084120", api_version="6.5", license_product_version="6.0"),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_security_support_reached", expect_finding=True,
              expect_release="6.5", expect_end_date="2022-10-15", expect_published="2024-03-05",
              expect_phase="end_of_service_life", expect_tg_ended=True, expect_ext_build=True)),
        ("esxi_6_0_ep25_eosl", build_about_xml(version="6.0.0", build="15517548", api_version="6.0", license_product_version="6.0"),
         dict(expect_outcome="matched", expect_reason="upstream_end_of_security_support_reached", expect_finding=True,
              expect_release="6.0", expect_end_date="2020-03-12", expect_published="2020-02-20",
              expect_phase="end_of_service_life", expect_tg_ended=True, expect_ext_build=False)),

        # --- Explicit negative (supported) cases with forged old target hints ---
        ("esxi_8_0_u3m_supported_despite_forged_target", build_about_xml(version="8.0.3", build="25926933", api_version="8.0.3.0", license_product_version="8.0"),
         dict(product="Forged VMware ESXi 6.5.0 build-4564106", expect_outcome="not_matched", expect_reason="general_support_active", expect_finding=False)),
        ("esxi_8_0_ga_supported", build_about_xml(version="8.0.0", build="20513097", api_version="8.0.0.0", license_product_version="8.0"),
         dict(expect_outcome="not_matched", expect_reason="general_support_active", expect_finding=False)),
        ("esxi_9_0_2_supported", build_about_xml(name="VMware ESX", version="9.0.2.0", build="25148076", api_version="9.0.2.0", license_product_version="9.0"),
         dict(expect_outcome="not_matched", expect_reason="general_support_active", expect_finding=False)),
        ("esxi_9_1_2_supported", build_about_xml(name="VMware ESXi", version="9.1.2.0", build="25946735", api_version="9.1.2.0", license_product_version="9.0"),
         dict(expect_outcome="not_matched", expect_reason="general_support_active", expect_finding=False)),

        # --- Exact build membership & cross-branch / cross-update mismatch controls ---
        ("cross_branch_7_0_3_with_8_0_ga_build_20513097_rejected", build_about_xml(version="7.0.3", build="20513097", api_version="7.0.3.0", license_product_version="7.0"),
         dict(expect_outcome="inconclusive", expect_reason="version_build_mismatch")),
        ("cross_update_7_0_3_with_7_0_1_build_16850804_rejected", build_about_xml(version="7.0.3", build="16850804", api_version="7.0.3.0", license_product_version="7.0"),
         dict(expect_outcome="inconclusive", expect_reason="version_build_mismatch")),
        ("non_published_integer_inside_old_7_0_span_rejected", build_about_xml(version="7.0.3", build="20000000", api_version="7.0.3.0", license_product_version="7.0"),
         dict(expect_outcome="inconclusive", expect_reason="build_not_in_published_catalog")),
        ("contradictory_api_update_on_7_0_3_rejected", build_about_xml(version="7.0.3", build="24784741", api_version="7.0.1.0", license_product_version="7.0"),
         dict(expect_outcome="inconclusive", expect_reason="api_version_mismatch")),
        ("contradictory_api_update_on_6_7_u3_rejected", build_about_xml(version="6.7.0", build="20497097", api_version="6.7.1", license_product_version="6.0"),
         dict(expect_outcome="inconclusive", expect_reason="api_version_mismatch")),
        ("documented_9_0_patch4", build_about_xml(name="VMware ESX", version="9.0.2.0200", build="25953133", api_version="9.0.2.0", license_product_version="9.0"),
         dict(expect_outcome="not_matched", expect_reason="general_support_active")),
        ("explicit_zero_mismatches_9_0_patch4", build_about_xml(name="VMware ESX", version="9.0.2.0", build="25953133", api_version="9.0.2.0", license_product_version="9.0"),
         dict(expect_outcome="inconclusive", expect_reason="version_build_mismatch")),
        ("contradictory_9_0_patch4_rejected", build_about_xml(name="VMware ESX", version="9.0.2.0200", build="25148076", api_version="9.0.2.0", license_product_version="9.0"),
         dict(expect_outcome="inconclusive", expect_reason="version_build_mismatch")),
        ("uncorroborated_5_5_branch_excluded", build_about_xml(version="5.5.0", build="9919047", api_version="5.5", license_product_version="5.0"),
         dict(expect_outcome="inconclusive", expect_reason="branch_outside_published_catalog")),

        # --- Explicit role & forged policy argument controls (ZERO requests) ---
        ("missing_service_role_zero_requests", build_about_xml(),
         dict(args_obj={}, expect_requests=0, expect_outcome="inconclusive", expect_reason="explicit_service_role_required")),
        ("unsupported_service_role_zero_requests", build_about_xml(),
         dict(args_obj={"service_role": "vcenter-server"}, expect_requests=0, expect_outcome="inconclusive", expect_reason="unsupported_service_role")),
        ("forged_version_arg_zero_requests", build_about_xml(),
         dict(args_obj={"service_role": "esxi-host-management", "version": "6.5.0"}, expect_requests=0, expect_outcome="inconclusive", expect_reason="unexpected_policy_argument")),

        # --- Product line / component distinction controls ---
        ("vcenter_server_rejected", build_about_xml(
            name="VMware vCenter Server", version="7.0.3", build="24322831", os_type="linux-x64",
            product_line_id="vpx", api_type="VirtualCenter", api_version="7.0.3.0",
            instance_uuid="0b1b10bb-c1ce-4cad-af0f-0e38d54b50a7",
            license_product_name="VMware VirtualCenter Server", license_product_version="7.0"),
         dict(expect_outcome="inconclusive", expect_reason="vcenter_server_not_esxi_host")),
        ("esxio_dpu_rejected", build_about_xml(product_line_id="esxio", os_type="vmnix-arm64"),
         dict(expect_outcome="inconclusive", expect_reason="esxio_dpu_not_standard_esxi_host")),
        ("legacy_esx_classic_rejected", build_about_xml(name="VMware ESX", version="4.1.0", build="348481", product_line_id="esx", api_version="4.1", license_product_version="4.0"),
         dict(expect_outcome="inconclusive", expect_reason="legacy_esx_classic_product_line")),
        ("esxi_arm64_rejected", build_about_xml(os_type="vmnix-arm64"),
         dict(expect_outcome="inconclusive", expect_reason="unsupported_esxi_arm64_architecture")),
        ("instance_uuid_on_hostd_rejected", build_about_xml(instance_uuid="11111111-2222-3333-4444-555555555555"),
         dict(expect_outcome="inconclusive", expect_reason="unexpected_instance_uuid_on_hostd")),

        # --- Ambiguous / forged response & transport controls ---
        ("full_name_mismatch_rejected", build_about_xml(full_name="VMware ESXi 7.0.3 build-99999999"),
         dict(expect_outcome="inconclusive", expect_reason="full_name_mismatch")),
        ("api_version_major_minor_mismatch_rejected", build_about_xml(version="7.0.3", api_version="8.0.3.0"),
         dict(expect_outcome="inconclusive", expect_reason="api_version_mismatch")),
        ("unknown_about_field_rejected", build_about_xml(extra_about_xml="<spoofed>1</spoofed>"),
         dict(expect_outcome="inconclusive", expect_reason="unrecognized_about_field")),
        ("intermediary_proxy_via_header_rejected", build_about_xml(),
         dict(extra_headers={"Via": "1.1 reverse-proxy"}, expect_outcome="inconclusive", expect_reason="intermediary_proxy_detected")),
        ("unexpected_session_cookie_rejected", build_about_xml(),
         dict(extra_headers={"Set-Cookie": "vmware_soap_session=abc; Path=/"}, expect_outcome="inconclusive", expect_reason="unexpected_session_cookie")),
        ("http_redirect_not_followed", b"",
         dict(status=301, content_type="text/html", extra_headers={"Location": "https://127.0.0.1/sdk"}, expect_outcome="inconclusive", expect_reason="http_redirect")),
        ("soap_fault_inconclusive", soap_fault,
         dict(status=500, expect_outcome="inconclusive", expect_reason="soap_fault")),
        ("missing_about_block_inconclusive", build_about_xml(include_about=False),
         dict(expect_outcome="inconclusive", expect_reason="missing_about")),
        ("non_xml_html_inconclusive", b"<html><body>Not VMware</body></html>",
         dict(content_type="text/html", expect_outcome="inconclusive", expect_reason="non_xml_content_type")),
        ("dtd_xxe_rejected", b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body/></soapenv:Envelope>',
         dict(expect_outcome="inconclusive", expect_reason="xml_parse_error")),
    ]

    for name, body, opts in cases:
        run_case(cli, script_path, name, body, **opts)
        print(f"PASS {name}")

    print(f"All {len(cases)} virtualization-public-build CLI loopback cases passed.")


if __name__ == "__main__":
    main()
