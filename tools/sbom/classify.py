"""Classify SBOM entries against the Installed (I) and Observed (O) reference sets.

Reads CycloneDX JSON, SPDX 2.x JSON, Syft native JSON, or Trivy native JSON and keeps
PyPI components (purl type ``pypi``). Components with no purl are matched by PEP 503
name when that name is an installed or observed distribution (reported as
``matched_without_purl``, since purl-based tools cannot use them); everything else,
including other purl ecosystems, is counted as out of scope.

SBOM entry labels
  observed              in I with the same version, and observed at runtime
  unobserved_inventory  in I with the same version, not observed under this workload
                        (NOT a false positive: the workload may simply not exercise it)
  version_mismatch      name is installed but the SBOM reports another version
  not_installed         name is not installed in the scanned environment (true false positive)
Observed-package labels
  covered               observed package is in the SBOM (name match)
  missed                observed package is absent from the SBOM
  installed_after_scan  observed package was not installed when the SBOM was generated

Reference metrics (coordinate final definitions with the evaluation script):
  runtime_coverage     = |S ∩ O| / |O|          (name level)
  inventory_precision  = |S ∩ I| / |S|          (name@version)
  inventory_recall     = |S ∩ I| / |I|          (name@version)
"""

import json
import re
from urllib.parse import unquote

TOOLING = {"pip", "setuptools", "wheel"}


def normalize(name):
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def parse_purl(purl):
    if not purl or not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    typ, _, rest = body.partition("/")
    name, _, version = rest.rpartition("@") if "@" in rest else (rest, "", "")
    name = unquote(name.rsplit("/", 1)[-1])
    return typ.lower(), name, unquote(version) or None


def _cdx_components(comps):
    for c in comps or []:
        yield c
        yield from _cdx_components(c.get("components"))


def load_sbom(path):
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    items, fmt, tool = [], None, None
    if doc.get("bomFormat") == "CycloneDX":
        fmt = "cyclonedx-%s" % doc.get("specVersion")
        t = (doc.get("metadata") or {}).get("tools")
        if isinstance(t, dict):
            t = t.get("components", [])
        if t:
            tool = ",".join("%s %s" % (x.get("name"), x.get("version", "")) for x in t)
        for c in _cdx_components(doc.get("components")):
            items.append((c.get("purl"), c.get("name"), c.get("version")))
    elif "spdxVersion" in doc:
        fmt = doc["spdxVersion"]
        tool = ",".join((doc.get("creationInfo") or {}).get("creators", []))
        for p in doc.get("packages", []):
            purl = next((r.get("referenceLocator") for r in p.get("externalRefs", [])
                         if r.get("referenceType") == "purl"), None)
            items.append((purl, p.get("name"), p.get("versionInfo")))
    elif "artifacts" in doc and "source" in doc:
        fmt = "syft-json"
        tool = "syft %s" % ((doc.get("descriptor") or {}).get("version", ""))
        for a in doc["artifacts"]:
            items.append((a.get("purl"), a.get("name"), a.get("version")))
    elif "Results" in doc or doc.get("SchemaVersion"):
        fmt = "trivy-json"
        tool = "trivy"
        for r in doc.get("Results") or []:
            for p in r.get("Packages") or []:
                purl = (p.get("Identifier") or p.get("PkgIdentifier") or {}).get("PURL")
                items.append((purl, p.get("Name"), p.get("Version")))
    else:
        raise ValueError("unrecognized SBOM format: %s" % path)

    pypi, no_purl, other = {}, {}, 0
    for purl, name, version in items:
        parsed = parse_purl(purl)
        if parsed is None:
            # No purl (e.g. a local/editable package): keep by name; classify() decides
            # whether the name is a Python distribution in the scanned environment.
            if name:
                no_purl.setdefault(normalize(name), set()).add(version)
            continue
        typ, pname, pver = parsed
        if typ != "pypi":
            other += 1
            continue
        pypi.setdefault(normalize(pname), set()).add(pver or version)
    return {"path": path, "format": fmt, "tool": tool, "pypi": pypi, "no_purl": no_purl,
            "out_of_scope": other}


def classify(sbom, installed_inv, observed_doc, exclude_tooling=False):
    I = {n: d["version"] for n, d in installed_inv["distributions"].items()}
    O = dict(observed_doc["observed"])
    S = {k: set(v) for k, v in sbom["pypi"].items()}
    # Components without a purl count only if their name is an installed or observed
    # Python distribution; they are flagged because purl-based tooling (e.g. a
    # vulnerability scanner) cannot match them.
    name_only = set()
    out_of_scope = sbom["out_of_scope"]
    for n, vs in sbom.get("no_purl", {}).items():
        if n in I or n in O:
            S.setdefault(n, set()).update(vs)
            name_only.add(n)
        else:
            out_of_scope += 1
    if exclude_tooling:
        for t in TOOLING:
            if t not in O:
                I.pop(t, None)
                S.pop(t, None)

    entries = []
    for name, versions in sorted(S.items()):
        for v in sorted(versions, key=str):
            if name not in I:
                label = "not_installed"
            elif v != I[name]:
                label = "version_mismatch"
            elif name in O:
                label = "observed"
            else:
                label = "unobserved_inventory"
            entries.append({"package": name, "version": v, "label": label,
                            "has_purl": name not in name_only})

    obs_rows = []
    for name, o in sorted(O.items()):
        if name not in I:
            label = "installed_after_scan"
        elif name in S:
            label = "covered"
        else:
            label = "missed"
        obs_rows.append({"package": name, "version": o.get("version"), "label": label,
                         "via": o.get("via"), "callsites": o.get("callsites", [])[:5],
                         "stable": o.get("stable")})

    s_pairs = {(n, v) for n, vs in S.items() for v in vs}
    i_pairs = set(I.items())
    o_names = set(O)
    metrics = {
        "S_pypi": len(s_pairs), "I": len(i_pairs), "O": len(o_names),
        "runtime_coverage": (len(o_names & set(S)) / len(o_names)) if o_names else None,
        "inventory_precision": (len(s_pairs & i_pairs) / len(s_pairs)) if s_pairs else None,
        "inventory_recall": (len(s_pairs & i_pairs) / len(i_pairs)) if i_pairs else None,
        "out_of_scope_components": out_of_scope,
        "matched_without_purl": len(name_only),
    }
    counts = {}
    for e in entries:
        counts[e["label"]] = counts.get(e["label"], 0) + 1
    for r in obs_rows:
        counts["observed_" + r["label"]] = counts.get("observed_" + r["label"], 0) + 1
    return {"sbom": sbom["path"], "format": sbom["format"], "tool": sbom["tool"],
            "workload": observed_doc.get("workload"), "metrics": metrics, "counts": counts,
            "sbom_entries": entries, "observed_packages": obs_rows,
            "site_startup_packages": sorted(observed_doc.get("site_startup_packages", {}))}


def to_markdown(results):
    lines = ["| Workload | SBOM | Tool | |S| | |I| | |O| | Runtime coverage | Inv. precision | Inv. recall | No purl | Missed |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    f = lambda x: "n/a" if x is None else "%.3f" % x
    for r in results:
        m = r["metrics"]
        missed = [o["package"] for o in r["observed_packages"] if o["label"] == "missed"]
        lines.append("| %s | %s | %s | %d | %d | %d | %s | %s | %s | %d | %s |" % (
            r["workload"], r["sbom"].split("/")[-1], (r["tool"] or "").split(",")[0], m["S_pypi"], m["I"], m["O"],
            f(m["runtime_coverage"]), f(m["inventory_precision"]), f(m["inventory_recall"]),
            m["matched_without_purl"], ", ".join(missed) or "–"))
    return "\n".join(lines) + "\n"
