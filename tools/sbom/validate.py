"""Validate the tracer against hand-labeled synthetic programs (Tier A).

Labels (JSON):
    {"apps": {"a01_static_import": {
        "expected": ["pyyaml"],          # must be observed under the workload
        "optional": [],                  # may or may not load (not scored)
        "decoys":   ["tabulate"],        # installed but never used: must NOT be observed
        "complete": false,               # true = expected list is exhaustive,
                                         #        so any other observed package is a false positive
        "pattern":  "static import"}}}

Labels (CSV), header ``app_id,package,label[,pattern]`` with label in
{expected, optional, decoy}. Package names are PEP 503 normalized before comparison.

Observed: a directory of observed JSON files from ``sbomtrace map``; each file's
"workload" field is matched to the app id.
"""

import csv
import json
import os
import re
from collections import defaultdict


def normalize(name):
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def load_labels(path):
    if path.endswith(".csv"):
        apps = defaultdict(lambda: {"expected": [], "optional": [], "decoys": [], "complete": False, "pattern": ""})
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                a = apps[row["app_id"].strip()]
                lab = row["label"].strip().lower()
                key = {"expected": "expected", "optional": "optional", "decoy": "decoys", "decoys": "decoys"}[lab]
                a[key].append(row["package"])
                if row.get("pattern"):
                    a["pattern"] = row["pattern"]
        return dict(apps)
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data.get("apps", data)


def load_observed_dir(path):
    out = {}
    for fn in sorted(os.listdir(path)):
        if fn.endswith(".json"):
            with open(os.path.join(path, fn), encoding="utf-8") as fh:
                d = json.load(fh)
            if "observed" in d:
                out[d["workload"]] = d
    return out


def validate(labels, observed):
    rows = []
    tot = defaultdict(int)
    for app, lab in sorted(labels.items()):
        exp = {normalize(p) for p in lab.get("expected", [])}
        opt = {normalize(p) for p in lab.get("optional", [])}
        dec = {normalize(p) for p in lab.get("decoys", [])}
        obs_doc = observed.get(app)
        if obs_doc is None:
            rows.append({"app": app, "status": "NO_TRACE", "pattern": lab.get("pattern", "")})
            tot["missing_traces"] += 1
            continue
        obs = set(obs_doc["observed"])
        tp, fn = exp & obs, exp - obs
        decoy_hits = dec & obs
        extra = obs - exp - opt - dec
        fp_extra = extra if lab.get("complete") else set()
        notes = []
        for c in obs_doc.get("untraced_children", []):
            notes.append("untraced child: %s (%s)" % (" ".join(c.get("argv", [])[:3]), c.get("untraced_reason")))
        if obs_doc.get("unmapped_modules"):
            notes.append("unmapped: %s" % ", ".join(obs_doc["unmapped_modules"][:5]))
        rows.append({
            "app": app, "pattern": lab.get("pattern", ""),
            "status": "PASS" if not fn and not decoy_hits and not fp_extra else "FAIL",
            "expected": sorted(exp), "true_positive": sorted(tp), "missed": sorted(fn),
            "decoy_hits": sorted(decoy_hits), "unlabeled_observed": sorted(extra - fp_extra),
            "false_positive_extra": sorted(fp_extra), "runs": obs_doc.get("runs"),
            "unstable": sorted(k for k, v in obs_doc["observed"].items() if not v["stable"]),
            "notes": notes,
        })
        for src in ("audit", "meta_path", "exec", "snapshot"):
            tot["src_" + src] += sum(1 for p in tp if src in obs_doc["observed"][p].get("evidence", []))
        tot["expected"] += len(exp)
        tot["tp"] += len(tp)
        tot["fn"] += len(fn)
        tot["decoys"] += len(dec)
        tot["decoy_hits"] += len(decoy_hits)
        tot["fp_extra"] += len(fp_extra)
        tot["apps"] += 1
        tot["pass"] += rows[-1]["status"] == "PASS"
    summary = {
        "apps_scored": tot["apps"],
        "apps_passed": tot["pass"],
        "missing_traces": tot["missing_traces"],
        "tracer_recall": (tot["tp"] / tot["expected"]) if tot["expected"] else None,
        "decoy_false_alarm_rate": (tot["decoy_hits"] / tot["decoys"]) if tot["decoys"] else None,
        "false_positives_complete_apps": tot["fp_extra"],
        "expected_total": tot["expected"],
        "true_positive_total": tot["tp"],
        "missed_total": tot["fn"],
        # Ablation: recall each observation source would reach on its own.
        "recall_by_source": {src: (tot["src_" + src] / tot["expected"]) if tot["expected"] else None
                             for src in ("audit", "meta_path", "exec", "snapshot")},
    }
    return {"summary": summary, "apps": rows}


def to_markdown(result):
    s = result["summary"]
    lines = ["# Tracer validation", "",
             "| App | Pattern | Status | Missed | Decoy hits | Unlabeled observed |",
             "|---|---|---|---|---|---|"]
    for r in result["apps"]:
        lines.append("| %s | %s | %s | %s | %s | %s |" % (
            r["app"], r.get("pattern", ""), r["status"],
            ", ".join(r.get("missed", [])) or "–", ", ".join(r.get("decoy_hits", [])) or "–",
            ", ".join(r.get("unlabeled_observed", [])) or "–"))
    lines += ["",
              "Tracer recall: %s (%s/%s expected packages)" % (
                  "n/a" if s["tracer_recall"] is None else "%.3f" % s["tracer_recall"],
                  s["true_positive_total"], s["expected_total"]),
              "Decoy false-alarm rate: %s" % ("n/a" if s["decoy_false_alarm_rate"] is None else "%.3f" % s["decoy_false_alarm_rate"]),
              "Apps passed: %d/%d" % (s["apps_passed"], s["apps_scored"]),
              "Recall by single source: " + ", ".join(
                  "%s=%s" % (k, "n/a" if v is None else "%.3f" % v) for k, v in s["recall_by_source"].items())]
    notes = [(r["app"], n) for r in result["apps"] for n in r.get("notes", [])]
    if notes:
        lines += ["", "## Notes"] + ["- %s: %s" % n for n in notes]
    return "\n".join(lines) + "\n"
