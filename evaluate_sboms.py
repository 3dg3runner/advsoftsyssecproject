#!/usr/bin/env python3
"""Compare CycloneDX static SBOMs with per-program dynamic ground truth.

Expected layout:
  sbom-root/prog_01/{syft.cdx.json,trivy.cdx.json,cyclonedx-py.cdx.json}
  ground-truth/prog_01.json

Primary metrics are package-name based. Version mismatches are reported
separately and do not count as package-level false positives/negatives.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote

TOOLS = ("syft", "trivy", "cyclonedx-py")


def norm_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower().strip()


def parse_pypi_purl(purl: str | None) -> tuple[str | None, str | None]:
    if not purl or not purl.startswith("pkg:pypi/"):
        return None, None
    body = purl[len("pkg:pypi/"):].split("?", 1)[0].split("#", 1)[0]
    name_version = body.split("@", 1)
    name = unquote(name_version[0]).split("/", 1)[0]
    version = unquote(name_version[1]) if len(name_version) == 2 else None
    return norm_name(name), version


def read_static(path: Path) -> dict[str, str | None]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("bomFormat") != "CycloneDX":
        raise ValueError(f"Not a CycloneDX SBOM: {path}")
    components: dict[str, str | None] = {}
    for component in data.get("components", []):
        name, version = parse_pypi_purl(component.get("purl"))
        if name:
            components[name] = version or component.get("version")
    return components


def read_dynamic(path: Path) -> dict[str, str | None]:
    data = json.loads(path.read_text(encoding="utf-8"))
    components = data.get("components", [])
    result: dict[str, str | None] = {}
    for component in components:
        purl_name, purl_version = parse_pypi_purl(component.get("purl"))
        raw_name = component.get("name")
        name = purl_name or (norm_name(raw_name) if raw_name else None)
        if name:
            result[name] = component.get("version") or purl_version
    return result


def score(static: dict[str, str | None], dynamic: dict[str, str | None]) -> dict:
    s, d = set(static), set(dynamic)
    tp_set, fp_set, fn_set = s & d, s - d, d - s
    tp, fp, fn = len(tp_set), len(fp_set), len(fn_set)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    version_mismatches = sorted(
        name for name in tp_set
        if static[name] and dynamic[name] and static[name] != dynamic[name]
    )
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "static_count": len(s), "dynamic_count": len(d),
        "empty_ground_truth": len(d) == 0,
        "true_positives": sorted(tp_set),
        "false_positives": sorted(fp_set),
        "false_negatives": sorted(fn_set),
        "version_mismatches": version_mismatches,
    }


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def make_figures(out: Path, rows: list[dict], failures: Counter) -> list[str]:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; CSV/JSON results were generated, figures skipped.", file=sys.stderr)
        return []
    generated = []
    tools = list(TOOLS)
    metric_names = ["precision", "recall", "f1"]
    means = {}
    for tool in tools:
        selected = [r for r in rows if r["tool"] == tool]
        # Macro average over all attempted programs; zero-ground-truth cases are
        # retained but flagged in the per-program output for transparent reporting.
        means[tool] = [sum(r[m] for r in selected) / len(selected) if selected else 0 for m in metric_names]
    fig, ax = plt.subplots(figsize=(9, 5))
    width = 0.23
    x = list(range(len(tools)))
    for i, metric in enumerate(metric_names):
        vals = [means[t][i] for t in tools]
        ax.bar([v + (i - 1) * width for v in x], vals, width, label=metric.title())
    ax.set_xticks(x, tools)
    ax.set_ylim(0, 1)
    ax.set_ylabel("Macro-average score")
    ax.set_title("Static SBOM package identification performance")
    ax.legend()
    fig.tight_layout()
    path = out / "metrics_by_tool.png"
    fig.savefig(path, dpi=200)
    plt.close(fig)
    generated.append(path.name)

    fig, ax = plt.subplots(figsize=(9, 5))
    counts = {t: [sum(r[k] for r in rows if r["tool"] == t) for k in ("tp", "fp", "fn")] for t in tools}
    bottom = [0] * len(tools)
    for idx, label in enumerate(("TP", "FP", "FN")):
        values = [counts[t][idx] for t in tools]
        ax.bar(tools, values, bottom=bottom, label=label)
        bottom = [a + b for a, b in zip(bottom, values)]
    ax.set_ylabel("Count across programs")
    ax.set_title("Aggregated component classification counts")
    ax.legend()
    fig.tight_layout()
    path = out / "confusion_counts_by_tool.png"
    fig.savefig(path, dpi=200)
    plt.close(fig)
    generated.append(path.name)

    if failures:
        labels, values = zip(*sorted(failures.items()))
        fig, ax = plt.subplots(figsize=(10, 5))
        ax.bar(labels, values)
        ax.set_ylabel("Count")
        ax.set_title("Observed SBOM discrepancy taxonomy")
        ax.tick_params(axis="x", rotation=25)
        fig.tight_layout()
        path = out / "failure_taxonomy.png"
        fig.savefig(path, dpi=200)
        plt.close(fig)
        generated.append(path.name)
    return generated


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom-root", required=True, help="Directory containing one subdirectory per program")
    parser.add_argument("--ground-truth", required=True, help="Directory containing prog_XX.json files")
    parser.add_argument("--out", required=True, help="Evaluation output directory")
    parser.add_argument("--programs", nargs="*", help="Optional program IDs, e.g. prog_01 prog_02; default discovers ground truth")
    args = parser.parse_args()
    sbom_root, gt_root, out = map(lambda p: Path(p).resolve(), (args.sbom_root, args.ground_truth, args.out))
    if not sbom_root.is_dir() or not gt_root.is_dir():
        parser.error("Both --sbom-root and --ground-truth must be existing directories")
    programs = sorted(args.programs or [p.stem for p in gt_root.glob("prog_*.json")])
    if not programs:
        parser.error(f"No prog_*.json ground-truth files found in {gt_root}")
    out.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    detail: dict = {}
    failures: Counter = Counter()
    missing = []
    for program in programs:
        gt_path = gt_root / f"{program}.json"
        if not gt_path.is_file():
            missing.append(f"{program}: missing ground truth")
            continue
        try:
            dynamic = read_dynamic(gt_path)
        except Exception as exc:
            missing.append(f"{program}: invalid ground truth ({exc})")
            continue
        detail[program] = {}
        for tool in TOOLS:
            sbom_path = sbom_root / program / f"{tool}.cdx.json"
            if not sbom_path.is_file():
                missing.append(f"{program}/{tool}: missing SBOM")
                continue
            try:
                static = read_static(sbom_path)
                result = score(static, dynamic)
            except Exception as exc:
                missing.append(f"{program}/{tool}: {exc}")
                continue
            detail[program][tool] = result
            row = {"program": program, "tool": tool, **{k: result[k] for k in ("tp", "fp", "fn", "precision", "recall", "f1", "static_count", "dynamic_count", "empty_ground_truth")}}
            rows.append(row)
            failures["Missing from static SBOM (FN)"] += result["fn"]
            failures["Static-only component (FP)"] += result["fp"]
            failures["Version mismatch (matched package)"] += len(result["version_mismatches"])
    if not rows:
        parser.error("No comparable SBOM/ground-truth pairs were found")

    fields = ["program", "tool", "tp", "fp", "fn", "precision", "recall", "f1", "static_count", "dynamic_count", "empty_ground_truth"]
    write_csv(out / "per_program_results.csv", rows, fields)

    summary = []
    for tool in TOOLS:
        selected = [r for r in rows if r["tool"] == tool]
        tp, fp, fn = (sum(r[k] for r in selected) for k in ("tp", "fp", "fn"))
        micro_p = tp / (tp + fp) if tp + fp else 0.0
        micro_r = tp / (tp + fn) if tp + fn else 0.0
        micro_f = 2 * micro_p * micro_r / (micro_p + micro_r) if micro_p + micro_r else 0.0
        summary.append({
            "tool": tool, "evaluated_programs": len(selected),
            "micro_precision": micro_p, "micro_recall": micro_r, "micro_f1": micro_f,
            "macro_precision": sum(r["precision"] for r in selected) / len(selected),
            "macro_recall": sum(r["recall"] for r in selected) / len(selected),
            "macro_f1": sum(r["f1"] for r in selected) / len(selected),
            "tp": tp, "fp": fp, "fn": fn,
        })
    write_csv(out / "tool_summary.csv", summary, list(summary[0]))
    write_csv(out / "failure_taxonomy.csv", [{"category": k, "count": v} for k, v in failures.items()], ["category", "count"])
    (out / "detailed_results.json").write_text(json.dumps({"programs": detail, "tool_summary": summary, "failure_taxonomy": dict(failures), "missing_or_invalid_inputs": missing}, indent=2), encoding="utf-8")
    figures = make_figures(out, rows, failures)
    manifest = {
        "programs_requested": len(programs), "comparisons_completed": len(rows),
        "expected_comparisons_if_all_programs_and_tools_succeed": len(programs) * len(TOOLS),
        "figures_generated": figures, "missing_or_invalid_inputs": missing,
        "metric_unit": "normalized PyPI distribution name; version mismatches reported separately",
        "zero_division": 0,
    }
    (out / "evaluation_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Completed {len(rows)} comparisons for {len(programs)} ground-truth programs.")
    print(f"Outputs: {out}")
    if missing:
        print(f"WARNING: {len(missing)} missing/invalid inputs; see evaluation_manifest.json")
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
