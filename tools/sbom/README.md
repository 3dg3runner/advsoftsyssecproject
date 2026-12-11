# sbomtrace

Runtime dependency observation for comparing SBOM inventories with what Python
workloads actually load. Part of *Benchmarking Software Supply Chain Security and
Visibility in Python-Based Agentic Frameworks* (CIS 6614).

Standard library only. The CLI needs Python 3.11+; the traced interpreter needs 3.8+
(3.10+ recommended for complete inventory data).

## How it works

```
                 target venv (never modified)
                ┌────────────────────────────────────────┐
 sbomtrace run ─┤ PYTHONPATH=bootstrap/  → sitecustomize │──► trace-<pid>.jsonl (one per process)
                │   audit hook   (import stmt, __import__,│
                │                 subprocess, os.exec,   │
                │                 ctypes.dlopen)         │
                │   meta_path observer (importlib.*)     │
                │   exec event (files run outside import)│
                │   sys.modules snapshot at exit/_exit   │
                └────────────────────────────────────────┘
 sbomtrace inventory ──► inventory.json   Installed set I  + RECORD file index
 sbomtrace map       ──► observed/W.json  Observed set O   (module → distribution)
 sbomtrace validate  ──► tracer recall / decoy false alarms on labeled Tier A apps
 sbomtrace classify  ──► SBOM entries labeled against I and O
```

Four observation sources, because none is complete on its own:

| Source | Sees | Misses |
|---|---|---|
| PEP 578 `import` audit event | import statements, `__import__` | **`importlib.import_module`** of a module that imports nothing further with statements (the event, like `-X importtime`, is raised only on the C import path) |
| `sys.meta_path` observer | every fresh import request incl. importlib, failed probes | code run from a file outside the import system |
| PEP 578 `exec` event | files executed outside the import system (`spec_from_file_location` + `exec_module` plugins never registered in `sys.modules`) | everything loaded through the normal import system (by design) |
| `sys.modules` snapshot | every module present at exit, with file paths | processes killed before exit, e.g. idle `multiprocessing.Pool` workers (falls back to events) |

Low footprint: the bootstrap uses only modules the interpreter has already loaded
(`sys`, `os`, `_thread`, `time`, the frozen importlib) plus the built-in `atexit`,
and writes JSON with its own encoder. It does not import `json`, `threading`, `dis`
or `importlib`, so it never hides a workload's first import of them. Anything it
does load is listed in each trace header as `harness_loaded`.

Child processes: `PYTHONPATH` and `SBOMTRACE_*` are inherited. When a launcher passes
an explicit `env=` (as MCP stdio clients do) the tracer adds its variables to that
mapping and records `env_injected: true`. Disable with `SBOMTRACE_INJECT_ENV=0`.
Children started with `-I`/`-E` cannot be traced; they are recorded with an
`untraced_reason`.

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

Or run many workloads from a TOML spec (inventories, runs and mapping in one step):

```bash
python -m sbomtrace batch --spec workloads.toml --out results/
python -m sbomtrace validate --labels labels.json --observed results/observed --out results/validation
```

`examples/demo/run_demo.sh` reproduces everything below end to end.

## Spec format (`workloads.toml`)

```toml
[defaults]
python = ".venv/bin/python"   # relative to the spec file
cwd = "apps"
repeat = 3
timeout = 120
env = { }                    # applied to every workload

[[workload]]
id = "a07_env_conditional_on"
cmd = ["{python}", "a07_env_conditional.py"]
env = { USE_FAST = "1" }
```

## Label format (Tier A)

JSON (`expected` must be observed, `decoys` are installed but must not be,
`complete: true` makes any other observed package a false positive):

```json
{"apps": {"a01_static_import": {"pattern": "static import", "expected": ["pyyaml"],
                                 "optional": [], "decoys": ["tabulate"], "complete": true}}}
```

or CSV with header `app_id,package,label,pattern` (`label` = expected | optional | decoy).
Package names are compared after PEP 503 normalization, so `PyYAML`, `pyyaml` and
`py_yaml` match.

## Output reference

`observed/W.json`
- `observed`: package → version, modules, `mapping_methods` (record / editable /
  namespace / top_level), `via` (import_statement / `__import__` /
  importlib.import_module / exec_file), `evidence` (audit / meta_path / exec / snapshot), `callsites`,
  `runs_seen`, `stable` (seen in every repetition)
- `site_startup_packages`: loaded by `.pth` files during interpreter startup, before
  any workload code (e.g. editable-install finders). Not counted in O.
- `attempted_not_loaded`: imports that were requested but failed (optional
  dependency probes such as `brotli` inside `try/except ImportError`)
- `child_processes`, `untraced_children`, `native_libraries`
- `first_party_modules`, `first_party_file_loaded`, `synthetic_modules`, `unmapped_modules`, `ambiguous_modules`

`classify/*/classification.json`: per-SBOM `sbom_entries` labeled observed /
unobserved_inventory / version_mismatch / not_installed, `observed_packages`
labeled covered / missed / installed_after_scan, and reference metrics:

| Metric | Definition |
|---|---|
| runtime coverage | \|S ∩ O\| / \|O\| (name) |
| inventory precision | \|S ∩ I\| / \|S\| (name@version) |
| inventory recall | \|S ∩ I\| / \|I\| (name@version) |

`unobserved_inventory` is **not** a false positive: the workload may simply not
exercise that package. Only `not_installed` and `version_mismatch` entries are errors.

## Demo results (13 pilot programs, 14 workloads × 2 repetitions)

| | |
|---|---|
| Tracer recall | 0.941 (16/17); the only miss is the `-I` isolated child, which is flagged as untraced |
| Decoy false-alarm rate | 0.000 |
| Recall by single source | audit 0.882 · meta_path 0.941 · snapshot 0.882–0.941 (varies with whether the Pool worker is killed before exit) |

| SBOM (CycloneDX-py 8.0.1) | Runtime coverage | Inventory recall | No purl |
|---|---|---|---|
| `environment` mode | 1.000 | 1.000 | 1 (editable plugin) |
| `requirements` mode (3 direct pins) | 0.231 | 0.200 | 0 |

## Known limitations

- Workload coverage: O contains only what the chosen workloads execute.
- Python children run with `-I`/`-E`, and non-Python processes (e.g. `npx` MCP
  servers), are recorded but not traced.
- Code loaded with `exec` of a *string* (no file), or by `ctypes`, has no PyPI
  distribution to map to; native libraries are listed separately. Files executed
  outside the import system are caught by the `exec` source and mapped through RECORD.
- Run `map` on the same machine as the trace (file paths are resolved with `realpath`).
- An existing `sitecustomize` in the target environment is chained, not replaced.
