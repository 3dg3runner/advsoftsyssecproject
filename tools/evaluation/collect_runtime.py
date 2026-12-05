#!/usr/bin/env python3
"""Execute each import-pattern program and record third-party distributions imported at runtime.

Run this with the SAME Python interpreter/environment used to prepare the target
program's dependencies. Standard-library and local imports are intentionally excluded.
"""
from __future__ import annotations

import argparse
import importlib.metadata as metadata
import json
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path


def normalize_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def child_code(program: Path, output: Path) -> str:
    # Audit hook captures import events including imports performed by importlib,
    # __import__, exec/eval, and most custom loading paths.
    return r'''import sys, runpy, json, importlib.metadata as md
from pathlib import Path
program, output = sys.argv[1], sys.argv[2]
observed = set()
def audit(event, args):
    if event == "import" and args and isinstance(args[0], str):
        observed.add(args[0])
sys.addaudithook(audit)
initial_modules = set(sys.modules)
status = "ok"
error = None
try:
    sys.argv = [program]
    runpy.run_path(program, run_name="__main__")
except BaseException as exc:
    status = "error"
    error = f"{type(exc).__name__}: {exc}"
# Also inspect newly loaded modules to cover loader paths that may not emit a
# normal import event. The collector process starts clean for each program.
observed.update(name for name in (set(sys.modules) - initial_modules) if isinstance(name, str))
root_names = {name.split(".", 1)[0] for name in observed if name}
package_map = md.packages_distributions()
dists = {}
for root in root_names:
    for dist_name in package_map.get(root, []):
        try:
            dist = md.distribution(dist_name)
            canonical = __import__("re").sub(r"[-_.]+", "-", dist.metadata["Name"]).lower()
            dists[canonical] = {"name": dist.metadata["Name"], "version": dist.version}
        except md.PackageNotFoundError:
            pass
payload = {
  "program": Path(program).stem,
  "status": status,
  "error": error,
  "observed_imports": sorted(observed),
  "components": [dict(v, purl="pkg:pypi/" + __import__("urllib.parse").parse.quote(v["name"], safe="") + "@" + v["version"]) for _, v in sorted(dists.items())]
}
Path(output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
raise SystemExit(0 if status == "ok" else 1)
'''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", default=sys.executable, help="Python interpreter for the test environment")
    parser.add_argument("--programs", required=True, help="Directory containing prog_*.py files")
    parser.add_argument("--out", required=True, help="Output directory for per-program ground-truth JSON")
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    interpreter = Path(args.python).resolve()
    programs = Path(args.programs).resolve()
    out = Path(args.out).resolve()
    if not interpreter.is_file():
        parser.error(f"Python interpreter not found: {interpreter}")
    if not programs.is_dir():
        parser.error(f"Programs directory not found: {programs}")
    files = sorted(programs.glob("prog_*.py"))
    if not files:
        parser.error(f"No prog_*.py files found in {programs}")
    out.mkdir(parents=True, exist_ok=True)
    failures = 0
    for program in files:
        destination = out / f"{program.stem}.json"
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as wrapper:
            wrapper.write(child_code(program, destination))
            wrapper_path = Path(wrapper.name)
        try:
            with tempfile.TemporaryDirectory(prefix=f"{program.stem}-") as workdir:
                result = subprocess.run(
                    [str(interpreter), str(wrapper_path), str(program), str(destination)],
                    cwd=workdir,
                    capture_output=True,
                    text=True,
                    timeout=args.timeout,
                    check=False,
                )
            (out / f"{program.stem}.stdout.log").write_text(result.stdout, encoding="utf-8")
            (out / f"{program.stem}.stderr.log").write_text(result.stderr, encoding="utf-8")
            if result.returncode != 0:
                failures += 1
                print(f"{program.stem}: FAILED (see stderr log)")
            else:
                print(f"{program.stem}: OK")
        except subprocess.TimeoutExpired:
            failures += 1
            destination.write_text(json.dumps({"program": program.stem, "status": "timeout", "components": [], "observed_imports": []}, indent=2), encoding="utf-8")
            print(f"{program.stem}: TIMEOUT")
        finally:
            wrapper_path.unlink(missing_ok=True)
    print(f"Collected {len(files)} programs; failures/timeouts: {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
