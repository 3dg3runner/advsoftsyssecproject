"""sbomtrace command line.

  sbomtrace inventory --python VENV/bin/python --out inventory.json
  sbomtrace run       --out traces/W --workload W [--repeat N] [--env K=V] -- VENV/bin/python app.py
  sbomtrace map       --trace traces/W --inventory inventory.json --out observed/W.json
  sbomtrace batch     --spec workloads.toml --out results/
  sbomtrace validate  --labels labels.json --observed results/observed --out results/validation
  sbomtrace classify  --sbom sbom.cdx.json [--sbom ...] --installed inventory-pre.json
                      --observed results/observed/W.json --out results/classify-W

Run with any Python >= 3.11; the target interpreter must be >= 3.8 (3.10+ recommended).
"""

import argparse
import json
import os
import subprocess
import sys
import time

from . import mapping, validate as validate_mod, classify as classify_mod

BOOTSTRAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bootstrap")
INVENTORY_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "inventory.py")


def _dump(obj, path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, sort_keys=False, default=sorted)


def take_inventory(python, out):
    # -I: ignore PYTHONPATH/user site/cwd so the snapshot reflects only the environment.
    subprocess.run([python, "-I", INVENTORY_SCRIPT, "--out", out], check=True)
    with open(out, encoding="utf-8") as fh:
        return json.load(fh)


def run_workload(cmd, out, workload, repeat=1, env_over=None, cwd=None, timeout=None):
    os.makedirs(out, exist_ok=True)
    metas = []
    for i in range(1, repeat + 1):
        rdir = os.path.join(os.path.abspath(out), "run-%02d" % i)
        os.makedirs(rdir, exist_ok=True)
        env = dict(os.environ)
        env.update(env_over or {})
        env["SBOMTRACE_OUT"] = rdir
        env["SBOMTRACE_WORKLOAD"] = workload
        env["PYTHONPATH"] = BOOTSTRAP + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        t0 = time.time()
        try:
            p = subprocess.run(cmd, env=env, cwd=cwd, timeout=timeout,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            code, output = p.returncode, p.stdout
        except subprocess.TimeoutExpired as e:
            code, output = "timeout", (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        meta = {"run": i, "cmd": cmd, "env_overrides": env_over or {}, "cwd": cwd,
                "exit": code, "seconds": round(time.time() - t0, 3)}
        with open(os.path.join(rdir, "meta.json"), "w") as fh:
            json.dump(meta, fh, indent=1)
        with open(os.path.join(rdir, "output.log"), "w") as fh:
            fh.write(output or "")
        metas.append(meta)
    return metas


def cmd_inventory(a):
    take_inventory(a.python, a.out)


def cmd_run(a):
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    env = dict(kv.split("=", 1) for kv in a.env)
    metas = run_workload(cmd, a.out, a.workload, a.repeat, env, a.cwd, a.timeout)
    for m in metas:
        print("run %d: exit=%s %.2fs" % (m["run"], m["exit"], m["seconds"]))


def cmd_map(a):
    with open(a.inventory, encoding="utf-8") as fh:
        inv = json.load(fh)
    obs = mapping.build_observed(a.trace, inv, a.workload)
    _dump(obs, a.out)
    print("%s: %d observed packages over %d run(s): %s" % (
        obs["workload"], len(obs["observed"]), obs["runs"], ", ".join(obs["observed"]) or "-"))


def cmd_batch(a):
    import tomllib
    with open(a.spec, "rb") as fh:
        spec = tomllib.load(fh)
    base = os.path.dirname(os.path.abspath(a.spec))
    dflt = spec.get("defaults", {})
    python = os.path.join(base, dflt["python"]) if not os.path.isabs(dflt["python"]) else dflt["python"]
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)

    pre = take_inventory(python, os.path.join(out, "inventory-pre.json"))
    results = []
    for w in spec["workload"]:
        if a.only and w["id"] not in a.only:
            continue
        cmd = [c.replace("{python}", python) for c in w["cmd"]]
        cwd = os.path.join(base, w.get("cwd", dflt.get("cwd", ".")))
        repeat = int(w.get("repeat", dflt.get("repeat", 1)))
        env = {**dflt.get("env", {}), **w.get("env", {})}
        metas = run_workload(cmd, os.path.join(out, "traces", w["id"]), w["id"], repeat, env, cwd,
                             w.get("timeout", dflt.get("timeout")))
        results.append((w["id"], metas))
        print("%-32s exits=%s" % (w["id"], [m["exit"] for m in metas]))

    post = take_inventory(python, os.path.join(out, "inventory-post.json"))
    added = sorted(set(post["distributions"]) - set(pre["distributions"]))
    if added:
        print("WARNING: installed during the runs (runtime installs): %s" % ", ".join(added))
    for wid, _ in results:
        obs = mapping.build_observed(os.path.join(out, "traces", wid), post, wid)
        _dump(obs, os.path.join(out, "observed", wid + ".json"))
        print("%-32s observed: %s" % (wid, ", ".join(obs["observed"]) or "-"))


def cmd_validate(a):
    labels = validate_mod.load_labels(a.labels)
    observed = validate_mod.load_observed_dir(a.observed)
    res = validate_mod.validate(labels, observed)
    md = validate_mod.to_markdown(res)
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        _dump(res, os.path.join(a.out, "validation.json"))
        with open(os.path.join(a.out, "validation.md"), "w") as fh:
            fh.write(md)
        import csv
        with open(os.path.join(a.out, "validation.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["app", "pattern", "status", "expected", "missed", "decoy_hits", "unlabeled_observed"])
            for r in res["apps"]:
                w.writerow([r["app"], r.get("pattern", ""), r["status"], ";".join(r.get("expected", [])),
                            ";".join(r.get("missed", [])), ";".join(r.get("decoy_hits", [])),
                            ";".join(r.get("unlabeled_observed", []))])
    print(md)


def cmd_classify(a):
    with open(a.installed, encoding="utf-8") as fh:
        inv = json.load(fh)
    with open(a.observed, encoding="utf-8") as fh:
        obs = json.load(fh)
    results = [classify_mod.classify(classify_mod.load_sbom(s), inv, obs, a.exclude_tooling) for s in a.sbom]
    md = classify_mod.to_markdown(results)
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        _dump(results, os.path.join(a.out, "classification.json"))
        with open(os.path.join(a.out, "classification.md"), "w") as fh:
            fh.write(md)
    print(md)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sbomtrace", description="Runtime dependency observation for SBOM comparison")
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("inventory", help="snapshot installed distributions of a target interpreter")
    p.add_argument("--python", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_inventory)

    p = sub.add_parser("run", help="run one workload under the tracer")
    p.add_argument("--out", required=True)
    p.add_argument("--workload", required=True)
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("--env", action="append", default=[], help="K=V override (repeatable)")
    p.add_argument("--cwd")
    p.add_argument("--timeout", type=float)
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("map", help="map a trace directory to the Observed set")
    p.add_argument("--trace", required=True)
    p.add_argument("--inventory", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--workload")
    p.set_defaults(func=cmd_map)

    p = sub.add_parser("batch", help="inventory + run + map every workload in a TOML spec")
    p.add_argument("--spec", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--only", nargs="*")
    p.set_defaults(func=cmd_batch)

    p = sub.add_parser("validate", help="score the tracer against labeled synthetic apps")
    p.add_argument("--labels", required=True)
    p.add_argument("--observed", required=True, help="directory of observed/*.json")
    p.add_argument("--out")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("classify", help="label SBOM entries against Installed and Observed sets")
    p.add_argument("--sbom", action="append", required=True)
    p.add_argument("--installed", required=True, help="inventory taken when the SBOM was generated")
    p.add_argument("--observed", required=True)
    p.add_argument("--exclude-tooling", action="store_true", help="drop pip/setuptools/wheel unless observed")
    p.add_argument("--out")
    p.set_defaults(func=cmd_classify)

    a = ap.parse_args(argv)
    a.func(a)


if __name__ == "__main__":
    main()
