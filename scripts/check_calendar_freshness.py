#!/usr/bin/env python3
"""Check that the vendor support calendars in scribe/*.lua are still current.

scribe/calendars.json records, for every module that holds dated vendor data,
when it was reviewed and until when it can be trusted. This script checks that
the record agrees with the Lua, then compares its dates with today.
"""

import argparse
import datetime
import json
import os
import re
import sys
from pathlib import Path

SCRIBE_DIR = Path(__file__).resolve().parent.parent / "scribe"
FIELDS = {"reviewed_on", "valid_through", "recheck_by", "next_cutoffs", "sources"}
DATE = re.compile(r"\b[0-9]{4}-[0-9]{2}-[0-9]{2}")
# A module may hold only month dates. They count when quoted, as in "2027-07".
MONTH = re.compile(r"""["'](?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])["']""")
SHARED_CORE = re.compile(
    r"^-- === BEGIN SCRIBE OBSERVATION CORE ===$.*?"
    r"^-- === END SCRIBE OBSERVATION CORE ===$", re.S | re.M)
# Strings are matched too, so that "--" inside one is not taken for a comment.
COMMENT_OR_STRING = re.compile(
    r"(?P<comment>--\[(?P<c>=*)\[.*?\](?P=c)\]|--[^\n]*)"
    r"|\[(?P<s>=*)\[.*?\](?P=s)\]"
    r'|"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'", re.S)


def module_code(lua):
    """Return the module's own code, without the shared core and comments."""
    lua = SHARED_CORE.sub("", lua)
    return COMMENT_OR_STRING.sub(lambda m: "" if m["comment"] else m[0], lua)


def parse_day(text):
    # Checked first because newer Pythons also accept forms such as 20270630.
    if not isinstance(text, str) or not DATE.fullmatch(text):
        raise ValueError(f"{text!r} is not a YYYY-MM-DD date")
    return datetime.date.fromisoformat(text)


def parse_cutoff(text):
    """Return the last day of a cutoff; some vendors publish only YYYY-MM."""
    if isinstance(text, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}", text):
        next_month = parse_day(text + "-01") + datetime.timedelta(days=31)
        return next_month.replace(day=1) - datetime.timedelta(days=1)
    return parse_day(text)


def check_record(entry, code):
    """Return the ways one record is malformed or disagrees with its Lua."""
    if not isinstance(entry, dict) or set(entry) != FIELDS:
        return ["record must have exactly these fields: " + ", ".join(sorted(FIELDS))]
    errors = []
    try:
        reviewed = parse_day(entry["reviewed_on"])
        horizons = dict(entry["recheck_by"])
        if entry["valid_through"] is not None:
            horizons["valid_through"] = entry["valid_through"]
        for name, text in horizons.items():
            if parse_day(text) < reviewed:
                errors.append(f"{name} {text} is before reviewed_on")
        for name, text in entry["next_cutoffs"].items():
            if parse_cutoff(text) <= reviewed:
                errors.append(f"next_cutoffs {name} {text} is not after reviewed_on")
            if f'"{text}"' not in code:
                errors.append(f"next_cutoffs {name} {text} is not in the Lua")
    except (AttributeError, TypeError, ValueError) as error:
        return [str(error)]
    if not entry["sources"]:
        errors.append("sources is empty")

    for constant, field in (("CALENDAR_REVIEWED_ON", "reviewed_on"),
                            ("CALENDAR_VALID_THROUGH", "valid_through")):
        found = re.findall(rf'^local {constant} = "([^"]*)"', code, re.M)
        expected = [] if entry[field] is None else [entry[field]]
        if found != expected:
            errors.append(f"{constant} in the Lua is {', '.join(found) or 'missing'}, "
                          f"but {field} is {entry[field]}")
    readable = len(re.findall(r'\brecheck_by\s*=\s*"[0-9-]+"', code))
    # Reads such as entry.recheck_by have no assignment; every assignment must be readable.
    if len(re.findall(r"""\brecheck_by\b["']?\s*\]?\s*=(?!=)""", code)) != readable:
        errors.append('write every recheck_by as recheck_by = "YYYY-MM-DD"')
    if entry["valid_through"] is None:
        late = [day for day in re.findall(r"""\b(?:date|cutoff|ends_on|end_date)\s*=\s*["']([0-9-]+)["']""", code)
                if day > entry["reviewed_on"][:len(day)]]
        if late:
            errors.append(f"valid_through is null, but the Lua has later end dates: {', '.join(late)}")
    in_lua = set(re.findall(r'\brecheck_by\s*=\s*"([^"]*)"', code))
    recorded = set(entry["recheck_by"].values())
    if in_lua != recorded:
        errors.append(f"recheck_by dates in the Lua are {sorted(in_lua)}, "
                      f"but the record has {sorted(recorded)}")
    return errors


def check_dates(entry, today, warn_days):
    """Yield (level, message) for each date in a valid record that needs a look."""
    horizons = [(f"{name} (recheck_by)", text) for name, text in entry["recheck_by"].items()]
    if entry["valid_through"] is not None:
        horizons.append(("calendar (valid_through)", entry["valid_through"]))
    for name, text in horizons:
        days = (parse_day(text) - today).days
        if days < 0:
            yield "FAIL", f"{name} ran out on {text}, {-days} days ago"
        elif days <= warn_days:
            yield "WARN", f"{name} runs out after {text}, {days} days left"
    for name, text in entry["next_cutoffs"].items():
        days = (parse_cutoff(text) - today).days
        if days < 0:
            yield "NOTE", f"{name}: published end date {text} has passed; the module already reports it"
        elif days <= warn_days:
            yield "NOTE", f"{name}: published end date {text} is near; the module handles it by itself"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--today", type=parse_day, metavar="YYYY-MM-DD",
                        default=datetime.datetime.now(datetime.timezone.utc).date(),
                        help="date to check against (default: the current UTC date)")
    parser.add_argument("--warn-days", type=int, default=45, metavar="N",
                        help="warn this many days ahead (default: 45)")
    parser.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    parser.add_argument("--scribe-dir", type=Path, default=SCRIBE_DIR, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    records = json.loads((args.scribe_dir / "calendars.json").read_text("utf-8"))["modules"]
    code = {path.stem: module_code(path.read_text("utf-8"))
            for path in args.scribe_dir.glob("*.lua")}
    dated = {name for name, text in code.items() if DATE.search(text) or MONTH.search(text)}

    seen = set()
    for name in sorted(dated | set(records)):
        if name not in records:
            results = [("ERROR", "has dates in its code but no record in scribe/calendars.json")]
        elif name not in code:
            results = [("ERROR", f"is recorded, but scribe/{name}.lua does not exist")]
        else:
            entry = records[name]
            results = [("ERROR", message) for message in check_record(entry, code[name])]
            if not results:
                results = list(check_dates(entry, args.today, args.warn_days))
        levels = {level for level, _ in results}
        seen |= levels
        status = next((level for level in ("ERROR", "FAIL", "WARN") if level in levels), "OK")
        summary = ""
        if name in records and "ERROR" not in levels:
            summary = (f"  reviewed {entry['reviewed_on']}, "
                       f"valid through {entry['valid_through'] or '(all releases ended)'}")
        print(f"{status:<5} {name}{summary}")
        for level, message in results:
            print(f"      {level}: {message}")
            if os.environ.get("GITHUB_ACTIONS") and level != "NOTE":
                kind = "warning" if level == "WARN" else "error"
                print(f"::{kind} file=scribe/calendars.json::{name}: {message}")

    if "ERROR" in seen:
        print("\nTo do: make scribe/calendars.json and the Lua agree. "
              "See 'Vendor support calendars' in scribe/README.md.")
    if seen & {"FAIL", "WARN"}:
        print("\nTo do: read the vendor pages listed under sources for each module above, "
              "then update its Lua and scribe/calendars.json together. "
              "See 'Vendor support calendars' in scribe/README.md.")
    failing = {"ERROR", "FAIL"} | ({"WARN"} if args.strict else set())
    return 1 if seen & failing else 0


if __name__ == "__main__":
    sys.exit(main())
