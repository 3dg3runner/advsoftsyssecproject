"""Map traced modules to installed distributions and build the Observed set (O).

Input:  a trace directory written by ``sbomtrace run`` (one sub-directory per
        repetition, one JSONL file per process) and an inventory.json written
        by ``sbomtrace inventory`` for the same environment.
Output: observed.json, the per-workload Observed set with the evidence behind
        every attribution.

Mapping order for each module (first match wins):
  1. record      module file is listed in a distribution's RECORD
  2. editable    module file is under an editable install's source root
  3. top_level   (site-packages file not in any RECORD, or no file information)
                 top-level import name -> distribution(s)
  4. namespace   PEP 420 namespace package: the distribution(s) owning files
                 under its search locations
  5. stdlib      builtin, frozen, or located in the interpreter's stdlib dirs
  6. first_party anything else (the workload's own code)
Run the mapper on the same machine as the trace, because file paths are
resolved with os.path.realpath.
"""

import json
import os
from collections import Counter, defaultdict

VENDOR_MARKERS = ("._vendor.", ".vendor.", "._vendored.", ".extern.")


def _real(p):
    try:
        return os.path.realpath(p)
    except Exception:
        return p


def _under(path, roots):
    for r in roots:
        if path == r or path.startswith(r.rstrip(os.sep) + os.sep):
            return r
    return None


class Mapper:
    def __init__(self, inventory):
        self.inv = inventory
        self.dists = inventory["distributions"]
        self.file_index = {}
        self.editable = []
        for norm, d in self.dists.items():
            for f in d.get("files", []):
                self.file_index.setdefault(f, norm)
            if d.get("editable_root"):
                self.editable.append((d["editable_root"], norm))
        self.site_dirs = inventory["site_packages"]
        self.stdlib_dirs = inventory["stdlib_dirs"]
        self.stdlib_names = set(inventory["stdlib_module_names"]) | set(inventory["builtin_module_names"])
        self.top_level = inventory.get("top_level_map", {})
        self._cache = {}

    def _top_level(self, name):
        root = name.split(".")[0]
        ds = self.top_level.get(root, [])
        if len(ds) == 1:
            return ("package", ds[0], "top_level")
        if len(ds) > 1:
            return ("ambiguous", ",".join(ds), "top_level")
        return None

    def map(self, name, file_=None, locations=None, origin=None):
        key = (name, file_, tuple(locations or ()), origin)
        if key in self._cache:
            return self._cache[key]
        res = self._map(name, file_, locations, origin)
        self._cache[key] = res
        return res

    def _map(self, name, file_, locations, origin):
        root = name.split(".")[0]
        path = file_ or (origin if origin and os.path.isabs(str(origin)) else None)
        if path:
            rp = _real(path)
            if rp in self.file_index:
                return ("package", self.file_index[rp], "record")
            for eroot, norm in self.editable:
                if _under(rp, [eroot]):
                    return ("package", norm, "editable")
            if _under(rp, self.site_dirs):
                return self._top_level(name) or ("unmapped", rp, "site_no_record")
            if _under(rp, self.stdlib_dirs):
                return ("stdlib", root, "stdlib_dir")
            return ("first_party", rp, "path")
        if locations:
            owners = set()
            locs = [_real(l) for l in locations]
            for f, norm in self.file_index.items():
                if _under(f, locs):
                    owners.add(norm)
            for eroot, norm in self.editable:
                if any(_under(l, [eroot]) or _under(eroot, [l]) for l in locs):
                    owners.add(norm)
            if len(owners) == 1:
                return ("package", owners.pop(), "namespace")
            if len(owners) > 1:
                return ("namespace_shared", ",".join(sorted(owners)), "namespace")
            if any(_under(l, self.stdlib_dirs) and not _under(l, self.site_dirs) for l in locs):
                return ("stdlib", root, "stdlib_dir")
            return ("first_party", ";".join(locs), "namespace")
        if root in self.stdlib_names or origin in ("built-in", "frozen"):
            return ("stdlib", root, "stdlib_name")
        return self._top_level(name) or ("unmapped", name, "no_file")


def read_trace_dir(trace_dir):
    """Yield (run_id, process_records) for every process file under trace_dir."""
    for dirpath, _dirs, files in sorted(os.walk(trace_dir)):
        for fn in sorted(files):
            if fn.startswith("trace-") and fn.endswith(".jsonl"):
                recs = []
                with open(os.path.join(dirpath, fn), encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if line:
                            try:
                                recs.append(json.loads(line))
                            except json.JSONDecodeError:
                                pass  # truncated final line of a killed process
                run_id = os.path.relpath(dirpath, trace_dir)
                yield run_id, recs


def build_observed(trace_dir, inventory, workload=None):
    m = Mapper(inventory)
    pkgs = {}
    startup = defaultdict(set)
    first_party, unmapped, ns_shared, ambiguous = set(), set(), set(), set()
    attempted, synthetic, file_loaded = set(), set(), set()
    stdlib = set()
    processes, children, untraced, native = [], [], [], set()
    runs = set()

    def pkg_entry(norm):
        if norm not in pkgs:
            d = m.dists.get(norm, {})
            pkgs[norm] = {"version": d.get("version"), "installed": norm in m.dists,
                          "modules": set(), "methods": Counter(), "via": Counter(),
                          "callsites": set(), "runs": set(), "pids": set(), "vendored_modules": set(),
                          "evidence": set()}
        return pkgs[norm]

    for run_id, recs in read_trace_dir(trace_dir):
        runs.add(run_id)
        header = next((r for r in recs if r.get("kind") == "header"), {})
        pid = header.get("pid")
        snap = next((r for r in reversed(recs) if r.get("kind") == "snapshot"), None)
        events = [r for r in recs if r.get("kind") == "import"]
        ev_by_mod, src_by_mod = {}, defaultdict(set)
        for e in events:
            ev_by_mod.setdefault(e["module"], e)
            src_by_mod[e["module"]].add(e.get("source", "audit"))

        modules = {}
        if snap:
            for s in snap["modules"]:
                modules[s["module"]] = s
            # Requested but never loaded: failed optional-dependency probes.
            for name, e in ev_by_mod.items():
                if name not in modules and name.split(".")[0] not in m.stdlib_names:
                    uc = e.get("user_caller") or e.get("caller") or {}
                    attempted.add("%s (%s:%s)" % (name, uc.get("file"), uc.get("line")))
        else:
            # Process ended without a snapshot (e.g. killed): fall back to the event stream.
            for name in ev_by_mod:
                modules.setdefault(name, {"module": name, "file": None, "locations": None,
                                          "origin": None, "preloaded": False})

        processes.append({"run": run_id, "pid": pid, "ppid": header.get("ppid"),
                          "argv": header.get("argv"), "imports": len(ev_by_mod),
                          "snapshot": snap["reason"] if snap else None})
        for r in recs:
            if r.get("kind") == "process":
                c = dict(r, run=run_id, pid=pid)
                children.append(c)
                if r.get("untraced_reason"):
                    untraced.append(c)
            elif r.get("kind") == "native":
                native.add(r["library"])
            elif r.get("kind") == "exec_file":
                # Code run from a file outside the import system (e.g. a plugin
                # loaded with spec_from_file_location + exec_module).
                main_file = (modules.get("__main__") or {}).get("file")
                if main_file and os.path.realpath(main_file) == os.path.realpath(r["file"]):
                    continue  # python -m / runpy running the entry script
                kind, val, method = m.map("<file>", r["file"])
                uc = r.get("user_caller") or r.get("caller") or {}
                site = "%s:%s" % (uc.get("file"), uc.get("line"))
                if kind == "package":
                    p = pkg_entry(val)
                    p["modules"].add("file:" + os.path.basename(r["file"]))
                    p["methods"][method] += 1
                    p["runs"].add(run_id)
                    p["pids"].add("%s:%s" % (run_id, pid))
                    p["evidence"].add("exec")
                    p["via"]["exec_file"] += 1
                    p["callsites"].add(site)
                else:
                    file_loaded.add("%s (loaded at %s)" % (r["file"], site))

        for name, s in modules.items():
            if name in ("__main__", "__mp_main__"):
                continue  # the workload's own entry script
            if snap and not s.get("file") and not s.get("locations") and not s.get("origin") \
                    and not s.get("preloaded"):
                # Exists only in sys.modules, created by an extension module at
                # runtime (e.g. Cython's cython_runtime); its owner is already mapped.
                synthetic.add(name)
                continue
            kind, val, method = m.map(name, s.get("file"), s.get("locations"), s.get("origin"))
            if s.get("preloaded") and name not in ev_by_mod:
                if kind == "package":
                    startup[val].add(name)
                continue
            if kind == "package":
                p = pkg_entry(val)
                p["modules"].add(name)
                p["methods"][method] += 1
                p["runs"].add(run_id)
                p["pids"].add("%s:%s" % (run_id, pid))
                if any(mk in "." + name + "." for mk in VENDOR_MARKERS):
                    p["vendored_modules"].add(name)
                for src in src_by_mod.get(name, ()):
                    p["evidence"].add(src)
                if snap and name in modules:
                    p["evidence"].add("snapshot")
                e = ev_by_mod.get(name)
                if e:
                    p["via"][e.get("via") or "unknown"] += 1
                    uc = e.get("user_caller") or e.get("caller")
                    if uc:
                        p["callsites"].add("%s:%s" % (uc.get("file"), uc.get("line")))
            elif kind == "stdlib":
                stdlib.add(val)
            elif kind == "first_party":
                first_party.add(name)
            elif kind == "namespace_shared":
                ns_shared.add("%s -> %s" % (name, val))
            elif kind == "ambiguous":
                ambiguous.add("%s -> %s" % (name, val))
            else:
                unmapped.add("%s (%s)" % (name, val))

    n_runs = len(runs)
    out_pkgs = {}
    for norm, p in sorted(pkgs.items()):
        out_pkgs[norm] = {
            "version": p["version"],
            "installed": p["installed"],
            "runs_seen": len(p["runs"]),
            "stable": len(p["runs"]) == n_runs,
            "modules": sorted(p["modules"]),
            "mapping_methods": dict(p["methods"]),
            "via": dict(p["via"]),
            "callsites": sorted(p["callsites"])[:20],
            "processes": sorted(p["pids"]),
            "vendored_modules": sorted(p["vendored_modules"]),
            # Which observation sources saw at least one module of this package
            # (audit hook, meta_path observer, exec of a file outside the import
            # system, final sys.modules snapshot).
            "evidence": sorted(p["evidence"]),
        }
    return {
        "workload": workload or os.path.basename(os.path.abspath(trace_dir)),
        "runs": n_runs,
        "observed": out_pkgs,
        "site_startup_packages": {k: sorted(v) for k, v in sorted(startup.items())},
        "first_party_modules": sorted(first_party),
        "first_party_file_loaded": sorted(file_loaded),
        "attempted_not_loaded": sorted(attempted),
        "synthetic_modules": sorted(synthetic),
        "unmapped_modules": sorted(unmapped),
        "ambiguous_modules": sorted(ambiguous),
        "namespace_shared_modules": sorted(ns_shared),
        "stdlib_top_level_count": len(stdlib),
        "processes": processes,
        "child_processes": children,
        "untraced_children": untraced,
        "native_libraries": sorted(native),
        "python": inventory.get("python"),
    }
