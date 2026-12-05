# Runtime ground truth and SBOM evaluation

This directory adds runtime observation and reproducible comparison to the existing `tools/sbom/run_sboms.py` workflow. The SBOM runner remains unchanged.

## Important interpretation

- Primary unit: normalized PyPI distribution name (`pkg:pypi/...`). Non-PyPI CycloneDX components are excluded.
- TP: package name appears in both the static SBOM and dynamic runtime ground truth.
- FP: package appears in the static SBOM but was not observed in that execution.
- FN: package was observed at runtime but absent from the static SBOM.
- Version mismatches are reported separately for matched package names; they do not change package-level TP/FP/FN.
- Runtime ground truth is execution-specific, not a proof that every possible dependency path was exercised.
- Empty dynamic ground truth is flagged. Scores use zero-division=0; interpret such rows cautiously.

## 1. Collect dynamic ground truth

Use the Python interpreter from the same prepared environment used for the corresponding test program. The collector runs each `prog_*.py` in a fresh child process, captures import events, maps top-level imported modules to installed distributions using `importlib.metadata`, and excludes standard-library modules without a PyPI distribution mapping.

```bash
python tools/evaluation/collect_runtime.py \
  --python /path/to/test-venv/bin/python \
  --programs python_import_patterns \
  --out artifacts/ground_truth
```

On Windows, use the environment interpreter at `Scripts\\python.exe`.

`prog_16_cli_arg_import.py` defaults to `math` when no command-line argument is passed. If testing an alternate branch, extend the collector with a per-program argument configuration and record it in the experiment metadata. The collector does not currently enumerate all branches automatically.

## 2. Generate static SBOMs

For each program, prepare the target environment as required by your experiment and run the existing SBOM runner. Store the outputs in this layout:

```text
artifacts/sboms/
  prog_01/
    syft.cdx.json
    trivy.cdx.json
    cyclonedx-py.cdx.json
  prog_02/
    ...
```

The three SBOM files for a program must correspond to the same prepared target environment and experimental condition. Record tool versions and installation inputs from each `run.json`.

## 3. Evaluate

```bash
python tools/evaluation/evaluate_sboms.py \
  --sbom-root artifacts/sboms \
  --ground-truth artifacts/ground_truth \
  --out artifacts/evaluation
```

Expected outputs:

- `per_program_results.csv` — metrics and TP/FP/FN for every program/tool pair
- `tool_summary.csv` — micro and macro metrics aggregated by tool
- `failure_taxonomy.csv` — counts of missing, static-only, and version-mismatched components
- `detailed_results.json` — component-level lists for auditability
- `evaluation_manifest.json` — coverage, skipped inputs, and figure manifest
- PNG charts when `matplotlib` is installed

Install plotting support with `python -m pip install matplotlib` if needed.

## 4. Statistical cautions and reporting

Micro metrics aggregate TP/FP/FN across all programs before calculating the score. Macro metrics average per-program scores so each program has equal weight. Report both, since they answer different questions. Do not describe a runtime-observed component as the complete dependency universe: unexecuted branches and optional paths can be missed. Similarly, an FP means “not observed in this run,” not necessarily “not a real dependency.”

The initial repository's 25 patterns are primarily standard-library import demonstrations; several do not import third-party PyPI packages. A benchmark with empty PyPI ground truth for a program is not informative for PyPI package precision/recall. The group should confirm that each benchmark scenario includes intended third-party agent-framework dependencies or treat standard-library-only programs as import-mechanics controls rather than meaningful PyPI SBOM scoring cases.
