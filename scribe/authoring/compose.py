#!/usr/bin/env python3
"""Compose a Scribe defensive observation module from observation_template.lua and a hook spec.

Scribe executes each module as a single self-contained Lua 5.4 file with no filesystem
require(). Child authors can either copy observation_template.lua directly or author a
hook-only spec file and compose it into a real native Scribe descriptor with this tool.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

CORE_BEGIN = "-- === BEGIN SCRIBE OBSERVATION CORE ==="
CORE_END = "-- === END SCRIBE OBSERVATION CORE ==="
SPEC_BEGIN = "-- === BEGIN MODULE HOOK SPEC ==="
SPEC_END = "-- === END MODULE HOOK SPEC ==="
DEFAULT_TEMPLATE = Path(__file__).resolve().parent / "observation_template.lua"
FRAGMENT_DIR = DEFAULT_TEMPLATE.parent / "fragments"
TRANSPORT_PROTOCOLS = {"tcp": ["tcp"], "udp": ["udp"], "any": ["tcp", "udp"]}


def extract_core(template_path: Path = DEFAULT_TEMPLATE) -> str:
    """Extract the canonical ObservationCore block from observation_template.lua."""
    text = template_path.read_text(encoding="utf-8")
    start = text.find(CORE_BEGIN)
    end = text.find(CORE_END)
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"Could not locate {CORE_BEGIN}..{CORE_END} markers in {template_path}")
    return text[start : end + len(CORE_END)]


def _extract_scribe_metadata(spec_source: str) -> tuple[str | None, str]:
    """Pull an optional single `-- scribe: {...}` line out of the spec source."""
    found: list[str] = []
    kept_lines: list[str] = []
    for line in spec_source.splitlines():
        stripped = line.strip()
        if stripped.startswith("-- scribe:"):
            found.append(stripped)
        else:
            kept_lines.append(line)
    if len(found) > 1:
        raise ValueError("Spec contains duplicate '-- scribe:' metadata lines")
    if not found:
        return None, spec_source
    raw_json = found[0][len("-- scribe:") :].strip()
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid '-- scribe:' JSON metadata: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("'-- scribe:' metadata must be a JSON object")
    return found[0], "\n".join(kept_lines).strip() + "\n"


def _infer_transport(spec_source: str, explicit_transport: str | None) -> str:
    if explicit_transport is not None:
        if explicit_transport not in TRANSPORT_PROTOCOLS:
            raise ValueError(f"Unsupported transport {explicit_transport!r}")
        return explicit_transport
    match = re.search(r"""\btransport\s*=\s*["'](tcp|udp|any)["']""", spec_source)
    if match:
        return match.group(1)
    raise ValueError(
        "Set transport to 'tcp', 'udp' or 'any' in the spec or pass --transport"
    )


def expand_fragment(match: re.Match[str]) -> str:
    """Use policy-only lines when the including hook opts into parser facts."""
    source = (FRAGMENT_DIR / match[1]).read_text(encoding="utf-8")
    return re.sub(
        r"(?m)^-- scribe-fragment-policy: (.*)\n",
        (lambda line: line[1] + "\n") if match[2] else "",
        source,
    ).rstrip()


def compose_source(
    spec_source: str,
    *,
    template_path: Path = DEFAULT_TEMPLATE,
    transport: str | None = None,
    header_comment: str | None = None,
    auto_return: bool = True,
) -> str:
    """Compose a standalone native Scribe Lua descriptor from core + hook spec source."""
    core_block = extract_core(template_path)
    scribe_line, body = _extract_scribe_metadata(spec_source)
    body = re.sub(
        r"(?m)^-- scribe-include: ([a-z0-9-]+\.lua)( policy)?$",
        expand_fragment,
        body,
    )
    if scribe_line is None:
        inferred = _infer_transport(body, transport)
        metadata = {"match": {"protocols": TRANSPORT_PROTOCOLS[inferred]}}
        scribe_line = "-- scribe: " + json.dumps(metadata, separators=(",", ":"))

    stripped_body = body.strip()
    # A spec may end with its own chunk-level return, for example to wrap the
    # composed descriptor. Appending a second return would not load.
    ends_with_return = re.search(r"(?:\A|\n)return\b[^\n]*\Z", stripped_body) is not None
    if (
        auto_return
        and not ends_with_return
        and not re.search(r"(?m)^\s*return\s+ObservationCore\.compose\s*\(", stripped_body)
    ):
        stripped_body = f"{stripped_body}\n\nreturn ObservationCore.compose(MODULE_SPEC)"

    parts = [
        "-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT",
    ]
    if header_comment:
        for line in header_comment.splitlines():
            parts.append(f"-- {line}" if line else "--")
    parts.extend(
        [
            scribe_line,
            "",
            core_block,
            "",
            SPEC_BEGIN,
            stripped_body,
            SPEC_END,
            "",
        ]
    )
    return "\n".join(parts)


def verify_with_scribe(scribe_cli: Path, script_path: Path) -> None:
    """Run `scribe-cli --check` and `--list-modules` against a composed module."""
    check_proc = subprocess.run(
        [str(scribe_cli), "--check", "--dialect", "sirius", "--script", str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if check_proc.returncode != 0:
        raise RuntimeError(
            f"scribe-cli --check failed ({check_proc.returncode}): {check_proc.stdout.strip()} {check_proc.stderr.strip()}"
        )
    list_proc = subprocess.run(
        [str(scribe_cli), "--list-modules", "--dialect", "sirius", "--script", str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if list_proc.returncode != 0:
        raise RuntimeError(
            f"scribe-cli --list-modules failed ({list_proc.returncode}): {list_proc.stdout.strip()} {list_proc.stderr.strip()}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compose a standalone Scribe observation module from observation_template.lua and a hook spec."
    )
    parser.add_argument("--spec", required=True, type=Path, help="Path to the module hook spec (.lua)")
    parser.add_argument("--output", required=True, type=Path, help="Destination path for the composed native Scribe module (.lua)")
    parser.add_argument(
        "--template",
        type=Path,
        default=DEFAULT_TEMPLATE,
        help=f"Path to observation_template.lua (default: {DEFAULT_TEMPLATE})",
    )
    parser.add_argument(
        "--transport",
        choices=tuple(TRANSPORT_PROTOCOLS),
        default=None,
        help="Explicit transport when no '-- scribe:' header is in the spec",
    )
    parser.add_argument(
        "--check-with",
        type=Path,
        default=None,
        help="Optional path to scribe-cli to run --check and --list-modules after composing",
    )
    args = parser.parse_args(argv)

    spec_source = args.spec.read_text(encoding="utf-8")
    composed = compose_source(spec_source, template_path=args.template, transport=args.transport)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(composed, encoding="utf-8")

    if args.check_with is not None:
        verify_with_scribe(args.check_with, args.output)

    print(f"Composed {args.output} ({len(composed.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
