#!/usr/bin/env python3
"""Compose web-origin-policy with the existing passive http-cors classifiers."""

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(SCRIBE / "authoring"))
from compose import compose_source  # noqa: E402


def module_source() -> str:
    cors = (SCRIBE / "authoring/fragments/http-cors-parser.lua").read_text()
    # Reuse only the path validator and the two singleton header classifiers
    # with their dependencies. The generated module is standalone at runtime.
    names = (
        "trim_ows", "add_unique", "has_invalid_bytes", "split_csv",
        "validate_path_value", "is_valid_port_str", "is_valid_ipv4",
        "is_valid_hostname", "is_valid_serialized_origin", "is_valid_origin_atom",
        "classify_allow_origin", "classify_allow_credentials",
    )
    functions = []
    for name in names:
        function = re.search(rf"(?ms)^local function {name}\(.*?^end$", cors)
        if function is None:
            raise ValueError(f"Missing http-cors function {name}")
        functions.append(function[0])
    spec = (HERE / "web-origin-policy.spec.lua").read_text()
    classifiers = "\n\n".join(functions)
    return compose_source(spec.replace("-- Passive http-cors classifiers", classifiers))


if __name__ == "__main__":
    (SCRIBE / "web-origin-policy.lua").write_text(module_source())
