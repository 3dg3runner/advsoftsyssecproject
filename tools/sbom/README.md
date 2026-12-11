# SBOM generator runner

Runs Syft, Trivy, and CycloneDX-Py against a prepared Python virtual
environment and records SBOMs, tool versions, installed inventory, and logs.

**Status:** installed-environment mode only. Manifest mode (RQ4) is not yet implemented.
This script generates inventories only. It does not execute workloads.

## Pinned versions
- Syft 1.57.2
- Trivy 0.76.2
- cyclonedx-bom 9.0.0
- Base image: python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b

## Quick start

```bash
# 1. Snapshot the environment before running anything (this is what SBOMs are compared against)
python -m sbomtrace inventory --python /path/venv/bin/python --out out/inventory-pre.json

# 2. Trace a workload (3 repetitions)
python -m sbomtrace run --out out/traces/crewai_provider --workload crewai_provider --repeat 3 \
    --env OPENAI_API_KEY=dummy -- /path/venv/bin/python workloads/crewai_provider.py

# 3. Map to distributions (use an inventory taken AFTER the runs so runtime installs map too)
python -m sbomtrace inventory --python /path/venv/bin/python --out out/inventory-post.json
python -m sbomtrace map --trace out/traces/crewai_provider --inventory out/inventory-post.json \
    --out out/observed/crewai_provider.json

# 4. Classify SBOMs generated from the same environment
python -m sbomtrace classify --installed out/inventory-pre.json \
    --observed out/observed/crewai_provider.json \
    --sbom sboms/syft.cdx.json --sbom sboms/trivy.cdx.json --sbom sboms/cdxpy-env.cdx.json \
    --exclude-tooling --out out/classify/crewai_provider
```

## Usage
    docker build -t sbom-lab .
    docker run --rm -it -v "$PWD":/work:Z sbom-lab bash

Inside the container (the target venv must be created inside the container):

    python -m venv /tmp/venv-case
    /tmp/venv-case/bin/pip install <packages>
    python run_sboms.py --venv /tmp/venv-case --out artifacts/<run-name>

The output directory must be new or empty. On Fedora with SELinux, keep the `:Z`
on the mount.

## Known limitations

- Workload coverage: O contains only what the chosen workloads execute.
- Python children run with `-I`/`-E`, and non-Python processes (e.g. `npx` MCP
  servers), are recorded but not traced.
- Code loaded with `exec` of a *string* (no file), or by `ctypes`, has no PyPI
  distribution to map to; native libraries are listed separately. Files executed
  outside the import system are caught by the `exec` source and mapped through RECORD.
- Run `map` on the same machine as the trace (file paths are resolved with `realpath`).
- An existing `sitecustomize` in the target environment is chained, not replaced.
