"""Installed-package inventory and file index for a target environment (stdlib only).

Run it WITH THE TARGET INTERPRETER, e.g.

    /path/to/venv/bin/python -I inventory.py --out inventory.json

(``sbomtrace inventory --python /path/to/venv/bin/python`` does this for you.)

The output is the "Installed" reference set (I) used in the comparison, plus the
data the mapper needs to turn module files into distributions:
  * every installed distribution with its PEP 503 normalized name, version,
    declared requirements, top-level import names, and the absolute paths of
    the files in its RECORD
  * editable-install source roots (from direct_url.json)
  * the interpreter's stdlib module names and directories and its site-packages
"""

import argparse
import json
import os
import re
import site
import sys
import sysconfig
from importlib import metadata


def normalize(name):
    """PEP 503 normalization: lowercase, runs of -_. collapse to '-'."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _real(p):
    try:
        return os.path.realpath(str(p))
    except Exception:
        return str(p)


def collect(include_files=True):
    site_dirs = []
    for d in list(getattr(site, "getsitepackages", lambda: [])()) + [p for p in sys.path if p.endswith("site-packages")]:
        r = _real(d)
        if r not in site_dirs:
            site_dirs.append(r)

    paths = sysconfig.get_paths()
    stdlib_dirs = sorted({_real(paths["stdlib"]), _real(paths["platstdlib"]),
                          _real(os.path.dirname(os.__file__))})

    top_level_map = {}
    try:
        for mod, dists in metadata.packages_distributions().items():
            top_level_map[mod] = sorted({normalize(d) for d in dists})
    except Exception:
        pass

    dists = {}
    for dist in metadata.distributions():
        raw = dist.metadata["Name"]
        if not raw:
            continue
        norm = normalize(raw)
        if norm in dists:
            # Duplicate metadata on sys.path; the first one wins, like the importer.
            dists[norm].setdefault("shadowed_versions", []).append(dist.version)
            continue
        entry = {
            "name": raw,
            "normalized": norm,
            "version": dist.version,
            "requires": dist.requires or [],
            "installer": (dist.read_text("INSTALLER") or "").strip() or None,
            "metadata_path": _real(getattr(dist, "_path", "")),
            "top_level": sorted(m for m, ds in top_level_map.items() if norm in ds),
            "editable_root": None,
            "files": [],
        }
        direct = dist.read_text("direct_url.json")
        if direct:
            try:
                info = json.loads(direct)
                if info.get("dir_info", {}).get("editable") and info.get("url", "").startswith("file://"):
                    from urllib.parse import urlparse, unquote
                    entry["editable_root"] = _real(unquote(urlparse(info["url"]).path))
            except Exception:
                pass
        if include_files:
            for f in dist.files or []:
                entry["files"].append(_real(dist.locate_file(f)))
        dists[norm] = entry

    return {
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "prefix": sys.prefix,
        "base_prefix": sys.base_prefix,
        "site_packages": site_dirs,
        "stdlib_dirs": stdlib_dirs,
        "stdlib_module_names": sorted(getattr(sys, "stdlib_module_names", ())),
        "builtin_module_names": sorted(sys.builtin_module_names),
        "top_level_map": top_level_map,
        "distributions": dists,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--no-files", action="store_true", help="omit RECORD file lists")
    a = ap.parse_args(argv)
    data = collect(include_files=not a.no_files)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
    print("inventory: %d distributions -> %s" % (len(data["distributions"]), a.out))


if __name__ == "__main__":
    main()
