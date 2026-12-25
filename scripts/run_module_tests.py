#!/usr/bin/env python3
"""Run every published Scribe module's own tests and print one line per module.

  python3 scripts/run_module_tests.py --scanner <app-scanner checkout> --scribe-cli <scribe binary>

For each module in scribe/manifest.json this
  1. compares its manifest digest and runs `scribe --check` on it;
  2. recomposes it, when it has a spec, and requires the published bytes;
  3. runs the tests in scribe/tests/<id>/, the tests app-scanner keeps for it, and its fixed-clock cases.

PASS means that tests ran and none failed. SKIP means that none ran. Anything skipped inside a
passing module is named on its line. All Go tests are overlaid on the scanner and compiled once per
package; neither checkout is written to. Needs Go, and Lua 5.4 or newer for clock_test.lua files.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "scribe/tests"
TIMEOUT = 900  # seconds, for one compile or one test program

# Tests that cannot apply to this run, by Go test name or Python skip reason. They are named on the
# module's line but are not skips, so --strict accepts them.
LEFT_OUT = (
    (r"FailClosed$", "needs a scanner without the capability"),
    (r"^TestRedisHelloLive$", "needs a live Redis or Valkey"),
    (r"SCRIBE_OLD_CLI", "needs a Scribe CLI without the release library"),
    (r"SCRIBE_APP_SCANNER", "its Go test runs directly instead"),
)

# Tests find the catalog through variables such as DNS_POLICY_REPO and COOKIE_POLICY_MODULE.
VARIABLE = re.compile(r'os\.Getenv\("(\w+_(?:(REPO|CATALOG|SCRIPTS)|(MODULE)|(SCRIBE_CLI)))"\)')
# Everything else in the caller's environment stays out: tests read variables that add live
# targets or write reports.
KEPT_ENV = re.compile(r"PATH|HOME|USER|LANG|LC_\w+|GO\w*|CGO_\w+|CC|CXX|SDKROOT|DEVELOPER_DIR|PKG_CONFIG\w*")


class Result:
    """What happened to one module."""

    def __init__(self, module):
        self.module = module
        self.steps = []      # "check ok", "compose identical", ...
        self.ran = []        # "Go 3 tests (41 cases)", ...
        self.skips = []      # reasons
        self.left_out = []   # reasons
        self.failures = []   # (what, output)

    def skip(self, name, reason):
        for pattern, why in LEFT_OUT:
            if re.search(pattern, name) or re.search(pattern, reason):
                self.left_out.append(f"{name} ({why})")
                return
        self.skips.append(f"{name} ({reason})")

    def status(self, strict):
        if self.failures or strict and (self.skips or not self.ran):
            return "FAIL"
        return "PASS" if self.ran else "SKIP"

    def line(self, strict):
        parts = [", ".join(self.steps)] if self.steps else []
        if self.failures:
            parts.append("failed: " + ", ".join(what for what, _ in self.failures))
        parts.append("ran " + " + ".join(self.ran) if self.ran else "no tests ran")
        if self.skips:
            parts.append(f"{len(self.skips)} skipped: " + ", ".join(self.skips))
        if self.left_out:
            parts.append("not applicable: " + ", ".join(self.left_out))
        return f"{self.status(strict)}  {self.module:<28} " + "; ".join(parts)


def call(command, env, cwd=ROOT):
    """Run a command and return its exit status and combined output."""
    try:
        done = subprocess.run([str(part) for part in command], cwd=str(cwd), env=env, timeout=TIMEOUT,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return done.returncode, done.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as late:
        return -1, (late.stdout or b"").decode("utf-8", "replace") + f"\nstopped after {TIMEOUT} s"
    except OSError as error:
        return -1, str(error)


def tail(output, lines=40):
    """The end of a program's output, without scanner logs and Go's lines about passing tests."""
    kept = []
    for line in output.rstrip().splitlines():
        if re.match(r"\d{4}/\d\d/\d\d \S+ (INFO|WARN) |\s*--- PASS: ", line):
            continue
        if line.startswith("=== ") and kept and kept[-1].startswith("=== "):
            kept.pop()
        kept.append(line)
    return "\n".join(kept[-lines:])


def count(number, noun):
    return f"{number} {noun}" + ("" if number == 1 else "s")


# --- Go tests ---------------------------------------------------------------------------------

class GoTests:
    """One module's Go tests in one directory of the scanner."""

    def __init__(self, module, folder):
        self.module, self.folder = module, folder
        self.overlay = {}    # path in the scanner -> fixture
        self.names = []      # test functions to run
        self.left_out = []   # names that LEFT_OUT covers
        self.env = {}
        self.binary = None
        self.error = ""

    def add(self, source, env_for, target=None):
        text = source.read_text()
        for name in re.findall(r"(?m)^func (Test\w+)\(", text):
            listed = any(re.search(pattern, name) for pattern, _ in LEFT_OUT)
            (self.left_out if listed else self.names).append(name)
        self.env.update(env_for(text, self.module))
        if target:
            self.overlay[str(target)] = str(source)

    def declared(self):
        """Package-level names, to find modules that cannot share a build. The files are gofmt'd."""
        found = set()
        for source in self.overlay.values():
            text = Path(source).read_text()
            package = re.search(r"(?m)^package (\w+)", text)[1]
            names = re.findall(r"(?m)^(?:func|type|var|const) (\w+)", text)
            for block in re.findall(r"(?ms)^(?:type|var|const) \($(.*?)^\)", text):
                names += re.findall(r"(?m)^\t(\w+)", block)
            found.update((package, name) for name in names if name not in ("_", "init"))
        return found


def find_go_tests(modules, scanner, env_for):
    """Collect the fixtures of this repository and the tests that app-scanner keeps for a module."""
    found = {}

    def tests_for(module, folder):
        return found.setdefault((module, folder), GoTests(module, folder))

    for module in modules:
        folder = TESTS / ("community" if module == "catalog" else module)
        for source in sorted(folder.glob("*_test.go")):
            package = re.search(r"(?m)^package (\w+)", source.read_text())[1]
            # Packages that the scanner does not have exist only in the overlay.
            place = "internal/" + {"scribe_test": "scribe"}.get(package, package)
            name = f"{module}_{source.name}".replace("-", "_")
            tests = tests_for(module, place)
            tests.add(source, env_for, scanner / place / name)
            if package == "scribeclock":
                harness = TESTS / "clock/harness_test.go"
                tests.env.update(env_for(harness.read_text(), module))
    for place in ("internal/scan", "internal/scribe"):
        for source in sorted((scanner / place).glob("*_test.go")):
            text = source.read_text()
            if VARIABLE.search(text):
                for module in modules:
                    if f'"{module}"' in text:
                        tests_for(module, place).add(source, env_for)
    return list(found.values())


def compile_go(units, scanner, work, env):
    """Compile units of one folder together; set binary or error on each."""
    folder = units[0].folder
    replace = {target: source for unit in units for target, source in unit.overlay.items()}
    if folder.endswith("/scribeclock"):
        replace[str(scanner / folder / "harness_test.go")] = str(TESTS / "clock/harness_test.go")
    build = Path(tempfile.mkdtemp(dir=str(work)))
    (build / "overlay.json").write_text(json.dumps({"Replace": replace}))
    # vet has to enter the folder, and one that exists only in the overlay cannot be entered.
    vet = [] if (scanner / folder).is_dir() else ["-vet=off"]
    started = time.time()
    status, output = call(["go", "test", "-c", "-race", *vet, "-mod=readonly", "-overlay", build / "overlay.json",
                           "-o", build / "tests", "./" + folder], env, scanner)
    print(f"compiled {folder} for {count(len(units), 'module')} in {time.time() - started:.0f} s"
          + ("" if status == 0 else " with errors"), file=sys.stderr, flush=True)
    if status == 0:
        for unit in units:
            unit.binary = build / "tests"
        return
    # Build the modules named in the errors on their own, so that one broken file fails one module.
    named = [unit for unit in units if any(Path(path).name in output for path in unit.overlay)
             or any(source in output for source in unit.overlay.values())]
    if len(units) == 1 or not named:
        for unit in units:
            unit.error = output
        return
    for unit in named:
        compile_go([unit], scanner, work, env)
    rest = [unit for unit in units if unit not in named]
    if rest:
        compile_go(rest, scanner, work, env)


def compile_all(units, scanner, work, env):
    for folder in sorted({unit.folder for unit in units}):
        groups = []  # [declared names, units]
        for unit in (unit for unit in units if unit.folder == folder):
            names = unit.declared()
            group = next((group for group in groups if not group[0] & names), None)
            if group is None:
                group = [set(), []]
                groups.append(group)
            group[0] |= names
            group[1].append(unit)
        for _, together in groups:
            compile_go(together, scanner, work, env)


def run_go(result, unit, scanner, env):
    """Run one module's tests and count only cases that really passed."""
    for name in unit.left_out:
        result.skip(name, "")
    if not unit.names:
        return 0, 0
    if unit.binary is None:
        result.failures.append((f"compile {unit.folder}", unit.error))
        return 0, 0
    folder = scanner / unit.folder
    status, output = call([unit.binary, "-test.run", "^(" + "|".join(unit.names) + ")$", "-test.v",
                           "-test.count=1", "-test.paniconexit0", f"-test.timeout={TIMEOUT - 60}s"],
                          {**env, **unit.env}, folder if folder.is_dir() else scanner)
    current, logged, outcome = "", {}, {}
    for line in output.splitlines():
        started = re.match(r"=== (?:RUN|NAME|CONT)\s+(\S+)", line)
        message = re.match(r"\s+\w+\.go:\d+: (.*)", line)
        ended = re.match(r"\s*--- (PASS|FAIL|SKIP): (\S+)", line)
        if started:
            current = started[1]
        elif message:
            logged[current] = message[1]
        elif ended:
            outcome[ended[2]] = ended[1]
    # A test whose cases were all skipped still says PASS, so look at the innermost cases.
    parents = {name.rsplit("/", 1)[0] for name in outcome if "/" in name}
    passed = [name for name in outcome if name not in parents and outcome[name] == "PASS"]
    for name in outcome:
        if outcome[name] == "SKIP":
            result.skip(name, logged.get(name, "no reason given"))
    if status != 0:
        broken = [name for name in outcome if outcome[name] == "FAIL" and "/" not in name]
        result.failures.append((" ".join(broken) or f"Go tests in {unit.folder}", output))
    else:
        for name in unit.names:
            if name not in outcome:
                result.skip(name, "the test program did not run it")
    return len({name.split("/")[0] for name in passed}), len(passed)


# --- Checks and scripts -----------------------------------------------------------------------

def check_module(result, entry, cli, env):
    path = ROOT / entry["path"]
    if not path.is_file():
        result.failures.append(("check", f"{path} does not exist"))
        return
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != entry["sha256"]:
        result.failures.append(("manifest digest", f"manifest {entry['sha256']}\nfile     {digest}"))
    status, output = call([cli, "--dialect", "sirius", "--check", "--script", path], env)
    if status != 0 or '"status":"checked"' not in output.replace(" ", ""):
        result.failures.append(("check", output))
    else:
        result.steps.append("check ok")


def compose_module(result, entry, work, env):
    folder = TESTS / result.module
    spec = folder / f"{result.module}.spec.lua"
    if not spec.is_file():
        result.steps.append("no spec")
        return
    made = work / f"{result.module}.lua"
    if (folder / "compose_module.py").is_file():
        # This composer adds functions from another fragment. Its own command writes into the checkout.
        command = [sys.executable, "-B", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import compose_module; "
                   "open(sys.argv[2], 'w').write(compose_module.module_source())", folder, made]
    else:
        command = [sys.executable, "-B", ROOT / "scribe/authoring/compose.py", "--spec", spec, "--output", made]
    status, output = call(command, env)
    if status != 0:
        result.failures.append(("compose", output))
        return
    ours, published = made.read_bytes().split(b"\n"), (ROOT / entry["path"]).read_bytes().split(b"\n")
    if ours == published:
        result.steps.append("compose identical")
        return
    at = next((n for n, (a, b) in enumerate(zip(ours, published)) if a != b), min(len(ours), len(published)))
    result.failures.append(("compose", f"{entry['path']} differs from its composed spec from line {at + 1}"))


def missing_for(text, env):
    """Name the tool that a Python test needs and this machine lacks, before running it."""
    # Definitions with `X | None` load on Python 3.9 only when annotations are not evaluated.
    if sys.version_info < (3, 10) and "from __future__ import annotations" not in text \
            and re.search(r"(?m)^\s*def .*\| None", text):
        return "needs Python 3.10 or newer"
    if 'which("openssl")' in text and "LibreSSL" in call(["openssl", "version"], env)[1]:
        return "needs OpenSSL on PATH; Go cannot read the EC certificates LibreSSL writes"
    return None


def run_scripts(result, cli, lua, env):
    folder = TESTS / result.module
    tests = scripts = 0
    # A verify script that starts no Go test holds the module's cases itself.
    verifiers = [path for path in folder.glob("verify*.py") if '"go", "test"' not in path.read_text()]
    for path in sorted(folder.glob("test_*.py")) + sorted(verifiers):
        text = path.read_text()
        if "__main__" not in text:
            result.skip(path.name, "it has no entry point")
            continue
        missing = missing_for(text, env)
        if missing:
            result.skip(path.name, missing)
            continue
        unittest = "unittest.main(" in text
        command = [sys.executable, "-B", path] + (["--scribe-cli", cli] if '"--scribe-cli"' in text else [])
        status, output = call(command + (["-v"] if unittest else []), env)
        if status != 0:
            result.failures.append((path.name, output))
        elif unittest:
            total = re.search(r"(?m)^Ran (\d+) tests?", output)
            skipped = re.findall(r"(?m)\.\.\. skipped (?:'|\")(.*)(?:'|\")$", output)
            for reason in skipped:
                result.skip(path.name, reason)
            # Output from a test can split a skip's line, so the summary has the real number.
            summary = re.search(r"(?m)^OK \(.*\bskipped=(\d+)", output)
            unexplained = (int(summary[1]) if summary else 0) - len(skipped)
            if unexplained > 0:
                result.skip(path.name, f"{count(unexplained, 'test')} skipped without a readable reason")
            real = max(0, int(total[1]) - len(skipped) - max(0, unexplained)) if total else 0
            tests += real
            if not real and not skipped and unexplained <= 0:
                result.skip(path.name, "it ran no tests")
        else:
            scripts += 1
    if tests:
        result.ran.append(f"Python {count(tests, 'test')}")
    if scripts:
        result.ran.append(f"Python {count(scripts, 'script')}")
    for path in sorted(folder.glob("*_test.lua")):
        if not lua:
            result.skip(path.name, "no Lua 5.4 or newer on PATH")
            continue
        status, output = call([lua, path], env)
        if status != 0:
            result.failures.append((path.name, output))
        else:
            result.ran.append(f"Lua {path.name}")


def find_lua(env):
    for name in ("lua5.4", "lua54", "lua"):
        path = shutil.which(name)
        if path and re.match(r"Lua 5\.[4-9]", call([path, "-v"], env)[1]):
            return path
    return None


# --- Command ----------------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scanner", type=Path, required=True, help="Community app-scanner checkout")
    parser.add_argument("--scribe-cli", type=Path, required=True, help="compiled scribe command")
    parser.add_argument("--only", help="comma-separated module ids; leaves out the catalog-wide suite")
    parser.add_argument("--jobs", type=int, default=4, help="modules tested at the same time (default 4)")
    parser.add_argument("--strict", action="store_true", help="count every skip as a failure")
    args = parser.parse_args()
    scanner, cli = args.scanner.resolve(), args.scribe_cli.resolve()
    if not (scanner / "internal/scan/scribe_phase.go").is_file():
        parser.error("--scanner must be an app-scanner checkout with the Scribe scan phase")
    if not os.access(str(cli), os.X_OK) or cli.is_dir():
        parser.error("--scribe-cli must be a compiled scribe command")
    if args.jobs < 1:
        parser.error("--jobs must be at least 1")
    manifest = json.loads((ROOT / "scribe/manifest.json").read_text())["modules"]
    modules = sorted(manifest) + ["catalog"]  # "catalog" is scribe/tests/community, about all modules
    if args.only is not None:
        modules = sorted({name.strip() for name in args.only.split(",")})
        unknown = [name for name in modules if name not in manifest]
        if unknown:
            parser.error(f"not in scribe/manifest.json: {', '.join(map(repr, unknown))}")

    def env_for(text, module):
        """Point the variables that a test file reads at this checkout."""
        return {name: str(ROOT if root else cli if tool else ROOT / f"scribe/{module}.lua")
                for name, root, _, tool in VARIABLE.findall(text)}

    with tempfile.TemporaryDirectory(prefix="scribe-") as temp:
        work = Path(temp)
        env = {key: value for key, value in os.environ.items() if KEPT_ENV.fullmatch(key)}
        env.update({
            "GOWORK": "off", "GOFLAGS": "-mod=readonly", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1",
            "SCRIBE_CLI": str(cli), "TMPDIR": temp,
            # go-api connects to PostgreSQL when imported; an unused socket folder keeps that local.
            "DB_HOST": temp,
        })
        lua, go = find_lua(env), shutil.which("go")
        units = find_go_tests(modules, scanner, env_for)
        if go:
            compile_all([unit for unit in units if unit.names], scanner, work, env)

        def test_module(module):
            result = Result(module)
            if module != "catalog":
                check_module(result, manifest[module], cli, env)
                compose_module(result, manifest[module], work, env)
            tests = cases = 0
            for unit in (unit for unit in units if unit.module == module):
                if go:
                    more_tests, more_cases = run_go(result, unit, scanner, env)
                    tests, cases = tests + more_tests, cases + more_cases
                else:
                    result.skip(f"Go tests in {unit.folder}", "go is not on PATH")
            if tests:
                result.ran.append(f"Go {count(tests, 'test')} ({count(cases, 'case')})")
            run_scripts(result, cli, lua, env)
            if not (result.ran or result.skips or result.failures):
                result.skips.append("no tests found for this module")
            return result

        results = []
        with ThreadPoolExecutor(args.jobs) as pool:
            for result in pool.map(test_module, modules):
                print(result.line(args.strict), flush=True)
                results.append(result)

    for result in results:
        for what, output in result.failures:
            print(f"\n--- {result.module}: {what}\n" + tail(output))
    totals = [result.status(args.strict) for result in results]
    partly = sum(1 for result in results if result.ran and result.skips)
    print(f"\n{totals.count('PASS')} passed, {totals.count('FAIL')} failed, {totals.count('SKIP')} skipped"
          f" of {len(results)}; {partly} ran with some tests skipped")
    return 1 if "FAIL" in totals else 0


if __name__ == "__main__":
    sys.exit(main())
