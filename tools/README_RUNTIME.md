# Runtime harness and experiments

This adds three new folders. Nothing already in the repo is modified.

| Folder | Purpose |
|---|---|
| `sbomtrace/` | Runtime observation harness (sbomtrace 0.2.0) and its CLI tools. Details in `sbomtrace/README.md`. |
| `experiments/tierA/` | Tracer validation (RQ1) — PyPI version of the 25 programs, labels, lockfiles, and results. See `experiments/tierA/RESULTS.md`. |
| `experiments/tierB/` | Five framework workloads + SBOMs from Syft, Trivy, and CycloneDX-Python, with comparisons (RQ2–RQ4). See `experiments/tierB/RESULTS_TIERB.md`. |

All results were collected on CPython 3.12 (Linux) with three runs per workload.

## How to rerun (Linux / macOS / WSL, Python 3.12)

```bash
export PYTHONPATH=$PWD/sbomtrace

# Tier A – tracer validation
cd experiments/tierA/pypi_variant
python3.12 -m venv venv && venv/bin/pip install -r requirements.lock
python3.12 -m sbomtrace batch --spec workloads.toml --out results
python3.12 -m sbomtrace validate --labels labels.json --observed results/observed --out results/validation
cd -

# Tier B – example with langchain (same pattern for autogen, crewai, smolagents, mcp)
cd experiments/tierB/langchain
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.lock
python3.12 -m sbomtrace batch --spec workloads.toml --out results
