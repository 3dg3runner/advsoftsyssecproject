# Runtime harness and experiments (Technique and Evaluation sections)

This adds three folders. Nothing existing in the repository is changed.

| Folder | What it is |
|---|---|
| `sbomtrace/` | The runtime observation harness (sbomtrace 0.2.0) and its command-line tools. See `sbomtrace/README.md`. |
| `experiments/tierA/` | Tracer validation (RQ1): the PyPI variant of the 25 programs, labels, lockfiles, results. See `experiments/tierA/RESULTS.md`. |
| `experiments/tierB/` | Five framework workloads, SBOMs from Syft 1.57.2, Trivy 0.76.2 and CycloneDX-Python 9.0.0, and the comparison (RQ2–RQ4). See `experiments/tierB/RESULTS_TIERB.md`. |

All results were produced on CPython 3.12 (Linux), three repetitions per workload.

## Rerun (Linux, macOS or WSL; Python 3.12)

```bash
export PYTHONPATH=$PWD/sbomtrace          # makes the sbomtrace commands available

# Tier A: tracer validation
cd experiments/tierA/pypi_variant
python3.12 -m venv venv && venv/bin/pip install -r requirements.lock
python3.12 -m sbomtrace batch --spec workloads.toml --out results
python3.12 -m sbomtrace validate --labels labels.json --observed results/observed --out results/validation
cd -

# Tier B: one framework (autogen, crewai, langchain, smolagents or mcp)
cd experiments/tierB/langchain
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.lock
python3.12 -m sbomtrace batch --spec workloads.toml --out results
```

SBOM generation and classification commands are in each `RESULTS` file.
