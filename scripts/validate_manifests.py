#!/usr/bin/env python3
"""Validate sirius-scripts manifests, file containment, and Scribe module SHA-256 digests."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def load_json_object(path: Path, label: str, errors: list[str]) -> dict[str, Any] | None:
    if not path.is_file() or path.is_symlink():
        errors.append(f"{label}: file not found or is a symlink ({path})")
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        errors.append(f"{label}: invalid JSON ({exc})")
        return None
    if not isinstance(data, dict):
        errors.append(f"{label}: top-level JSON value must be an object")
        return None
    return data


def resolve_contained_file(
    repo_root: Path,
    allowed_subdir: str,
    raw_path: Any,
    context: str,
) -> tuple[Path | None, str | None]:
    if not isinstance(raw_path, str) or not raw_path or raw_path != raw_path.strip():
        return None, f"{context}: path must be a non-empty string without leading/trailing whitespace"
    if "\\" in raw_path or "\x00" in raw_path:
        return None, f"{context}: path {raw_path!r} contains disallowed characters"

    posix = PurePosixPath(raw_path)
    if posix.is_absolute() or raw_path.startswith("/"):
        return None, f"{context}: path {raw_path!r} must be relative"
    if any(part in ("", ".", "..") for part in posix.parts):
        return None, f"{context}: path {raw_path!r} contains path traversal or empty segments"
    if len(posix.parts) < 2 or posix.parts[0] != allowed_subdir:
        return None, f"{context}: path {raw_path!r} must reside under '{allowed_subdir}/'"

    current = repo_root
    for part in posix.parts:
        current = current / part
        if current.is_symlink():
            return None, f"{context}: path {raw_path!r} traverses or targets a symlink ({current})"

    allowed_dir = (repo_root / allowed_subdir).resolve()
    resolved = current.resolve()
    if resolved == allowed_dir or not resolved.is_relative_to(allowed_dir):
        return None, f"{context}: path {raw_path!r} escapes '{allowed_subdir}/'"
    if not resolved.is_file():
        return None, f"{context}: referenced file does not exist on disk ({raw_path!r})"

    return resolved, None


def validate_repo(repo_root: Path) -> tuple[list[str], dict[str, int]]:
    errors: list[str] = []
    counts = {"nse_scripts": 0, "default_scripts": 0, "scribe_modules": 0}
    repo_root = repo_root.resolve()

    # 1. Validate manifest.json and NSE script paths under nse/
    manifest = load_json_object(repo_root / "manifest.json", "manifest.json", errors)
    nse_scripts: dict[str, Path] = {}
    if manifest is not None:
        scripts = manifest.get("scripts")
        if not isinstance(scripts, dict):
            errors.append("manifest.json: 'scripts' must be an object")
        else:
            seen_nse_paths: dict[Path, str] = {}
            for script_id, entry in scripts.items():
                if not isinstance(script_id, str) or not script_id:
                    errors.append(f"manifest.json: invalid script key {script_id!r}")
                    continue
                if not isinstance(entry, dict):
                    errors.append(f"manifest.json: scripts[{script_id!r}] must be an object")
                    continue
                resolved, err = resolve_contained_file(
                    repo_root,
                    "nse",
                    entry.get("path"),
                    f"manifest.json: scripts[{script_id!r}].path",
                )
                if err is not None:
                    errors.append(err)
                    continue
                assert resolved is not None
                if resolved in seen_nse_paths:
                    errors.append(
                        f"manifest.json: duplicate NSE script path {entry.get('path')!r} "
                        f"shared by {seen_nse_paths[resolved]!r} and {script_id!r}"
                    )
                    continue
                seen_nse_paths[resolved] = script_id
                nse_scripts[script_id] = resolved
            counts["nse_scripts"] = len(scripts)

    # 2. Validate defaults.json against manifest.json and disk
    defaults = load_json_object(repo_root / "defaults.json", "defaults.json", errors)
    if defaults is not None:
        nse_cfg = defaults.get("nse")
        if not isinstance(nse_cfg, dict):
            errors.append("defaults.json: 'nse' must be an object")
        else:
            default_scripts = nse_cfg.get("default_scripts")
            if not isinstance(default_scripts, list):
                errors.append("defaults.json: 'nse.default_scripts' must be a list")
            else:
                seen_defaults: set[str] = set()
                for idx, script_id in enumerate(default_scripts):
                    if not isinstance(script_id, str) or not script_id:
                        errors.append(f"defaults.json: nse.default_scripts[{idx}] must be a non-empty string")
                        continue
                    if script_id in seen_defaults:
                        errors.append(f"defaults.json: duplicate default script {script_id!r}")
                        continue
                    seen_defaults.add(script_id)
                    if script_id not in nse_scripts:
                        errors.append(
                            f"defaults.json: default script {script_id!r} is missing from manifest.json "
                            "or its file is missing under nse/"
                        )
                    elif not nse_scripts[script_id].is_file():
                        errors.append(
                            f"defaults.json: default script {script_id!r} does not exist on disk"
                        )
                counts["default_scripts"] = len(default_scripts)

    # 3. Validate scribe/manifest.json, file containment, metadata, and SHA-256 digests
    scribe_manifest = load_json_object(
        repo_root / "scribe" / "manifest.json",
        "scribe/manifest.json",
        errors,
    )
    if scribe_manifest is not None:
        modules = scribe_manifest.get("modules")
        if not isinstance(modules, dict):
            errors.append("scribe/manifest.json: 'modules' must be an object")
        else:
            seen_scribe_paths: dict[Path, str] = {}
            for module_key, entry in modules.items():
                ctx = f"scribe/manifest.json: modules[{module_key!r}]"
                if not isinstance(module_key, str) or not module_key:
                    errors.append(f"scribe/manifest.json: invalid module key {module_key!r}")
                    continue
                if not isinstance(entry, dict):
                    errors.append(f"{ctx} must be an object")
                    continue

                module_id = entry.get("id")
                if not isinstance(module_id, str) or module_id != module_key:
                    errors.append(f"{ctx}: 'id' ({module_id!r}) must match map key {module_key!r}")

                dialect = entry.get("dialect")
                if dialect != "sirius":
                    errors.append(f"{ctx}: 'dialect' ({dialect!r}) must be 'sirius'")

                min_api_version = entry.get("min_api_version")
                if (
                    not isinstance(min_api_version, int)
                    or isinstance(min_api_version, bool)
                    or min_api_version < 1
                ):
                    errors.append(
                        f"{ctx}: 'min_api_version' ({min_api_version!r}) must be an integer >= 1"
                    )

                resolved, err = resolve_contained_file(
                    repo_root,
                    "scribe",
                    entry.get("path"),
                    f"{ctx}.path",
                )
                if err is not None:
                    errors.append(err)
                elif resolved is not None:
                    if resolved in seen_scribe_paths:
                        errors.append(
                            f"{ctx}: duplicate module path {entry.get('path')!r} "
                            f"shared by {seen_scribe_paths[resolved]!r} and {module_key!r}"
                        )
                    else:
                        seen_scribe_paths[resolved] = module_key

                expected_sha = entry.get("sha256")
                if not isinstance(expected_sha, str) or not SHA256_RE.fullmatch(expected_sha):
                    errors.append(f"{ctx}: 'sha256' must be a 64-character lowercase hex digest")
                elif resolved is not None:
                    actual_sha = hashlib.sha256(resolved.read_bytes()).hexdigest()
                    if actual_sha != expected_sha:
                        errors.append(
                            f"{ctx}: sha256 mismatch for {entry.get('path')!r}: "
                            f"manifest has {expected_sha}, disk has {actual_sha}"
                        )
            counts["scribe_modules"] = len(modules)

    return errors, counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (defaults to parent of scripts/)",
    )
    args = parser.parse_args(argv)

    errors, counts = validate_repo(args.root)
    if errors:
        print(f"Manifest validation failed with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        "Manifest validation passed: "
        f"{counts['nse_scripts']} NSE scripts, "
        f"{counts['default_scripts']} default NSE scripts, "
        f"{counts['scribe_modules']} Scribe modules."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
