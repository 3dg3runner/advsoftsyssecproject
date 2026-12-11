#!/usr/bin/env bash
# Rebuilds the demo environment, traces the 14 synthetic apps, validates the tracer,
# and classifies two CycloneDX-py SBOMs against the results.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
cd "$HERE"

if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
  .venv/bin/pip install -q pyyaml python-dateutil colorama requests attrs toml tabulate jaraco.functools
  .venv/bin/pip install -q -e ./localplugin
fi
# SBOM generator lives in its own venv so it never appears in the scanned environment.
if [ ! -x .tools/bin/cyclonedx-py ]; then
  python3 -m venv .tools
  .tools/bin/pip install -q cyclonedx-bom
fi

cd "$ROOT"
R=examples/demo/results
rm -rf "$R"
python3 -m sbomtrace batch --spec examples/demo/workloads.toml --out "$R"
python3 -m sbomtrace validate --labels examples/demo/labels.json --observed "$R/observed" --out "$R/validation"

mkdir -p "$R/sboms"
examples/demo/.tools/bin/cyclonedx-py environment --of JSON -o "$R/sboms/cdxpy-environment.cdx.json" examples/demo/.venv/bin/python
examples/demo/.tools/bin/cyclonedx-py requirements --of JSON -o "$R/sboms/cdxpy-requirements.cdx.json" examples/demo/requirements.txt
python3 -m sbomtrace map --trace "$R/traces" --inventory "$R/inventory-post.json" \
  --out "$R/observed-union/demo_union.json" --workload demo_union
python3 -m sbomtrace classify --installed "$R/inventory-pre.json" --observed "$R/observed-union/demo_union.json" \
  --sbom "$R/sboms/cdxpy-environment.cdx.json" --sbom "$R/sboms/cdxpy-requirements.cdx.json" \
  --exclude-tooling --out "$R/classify-union"
