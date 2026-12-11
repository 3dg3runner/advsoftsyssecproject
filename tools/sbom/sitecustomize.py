"""sbomtrace runtime bootstrap.

This file is placed on PYTHONPATH by ``sbomtrace run``. The interpreter's ``site``
module imports ``sitecustomize`` automatically at startup, so every Python process
started by the workload (including child processes that inherit the environment)
installs the observation hooks before any workload code runs.

Nothing here is installed into the target environment, so the tracer never shows up
in the environment's package inventory or in any SBOM generated from it.

Low footprint: the bootstrap uses only modules the interpreter has already loaded
(sys, os, _thread, time, the frozen importlib) plus the built-in ``atexit``. It does
not import json, threading, dis or importlib, so it does not hide a workload's own
first import of those modules. Anything it does add is listed in the header as
``harness_loaded``.

What is recorded (one JSON object per line, one file per process):
  header     process metadata (pid, ppid, executable, argv, python version)
  import     every *fresh* module import request, from two sources: the PEP 578
             "import" audit event (import statements, __import__) and a passive
             sys.meta_path observer (needed because importlib.import_module goes
             through importlib._bootstrap and does not raise the audit event).
             Each record has the calling site and the mechanism. Requests that
             fail (optional dependency probes) are recorded too; the final
             snapshot tells loads apart from failed attempts.
  exec_file  code executed from a file OUTSIDE the normal import system (PEP 578
             "exec" event), e.g. a plugin loaded with spec_from_file_location +
             exec_module that is never registered in sys.modules
  process    child process launches (subprocess.Popen, os.exec*, os.posix_spawn,
             os.spawn*, os.system), flagged when the child is unlikely to be traced
  native     native libraries opened through ctypes
  snapshot   the final sys.modules contents with file locations, written at exit
             (also on os._exit, which multiprocessing fork workers use)
"""

import sys
import os

_OUT_DIR = os.environ.get("SBOMTRACE_OUT")
_PRE_HARNESS = set(sys.modules)


# ---------------------------------------------------------------- minimal JSON
_ESC = {i: "\\u%04x" % i for i in range(32)}
_ESC[ord('"')] = '\\"'
_ESC[ord("\\")] = "\\\\"


def _enc(o):
    if o is None:
        return "null"
    if o is True:
        return "true"
    if o is False:
        return "false"
    if isinstance(o, int):
        return str(o)
    if isinstance(o, float):
        return repr(o) if o == o and o not in (float("inf"), float("-inf")) else '"%r"' % o
    if isinstance(o, str):
        return '"' + o.translate(_ESC) + '"'
    if isinstance(o, dict):
        return "{" + ",".join(_enc(str(k)) + ":" + _enc(v) for k, v in o.items()) + "}"
    if isinstance(o, (list, tuple, set, frozenset)):
        return "[" + ",".join(_enc(v) for v in o) + "]"
    return _enc(str(o))


def _install():
    import _thread
    import time

    # IMPORT_NAME opcode number, without importing dis/opcode.
    import_name_op = None
    try:
        md = sys.modules.get("_opcode_metadata") or sys.modules.get("opcode")
        if md is not None:
            import_name_op = md.opmap["IMPORT_NAME"]
        else:
            # Find it from a compiled probe: the opcode whose argument names the
            # imported module is the only one shared by every "import <name>".
            a = compile("import zz_a", "<p>", "exec").co_code
            b = compile("x = 1\nimport zz_b", "<p>", "exec").co_code
            ops_a = {a[i] for i in range(0, len(a), 2)}
            ops_b = {b[i] for i in range(0, len(b), 2)}
            c = compile("x = 1", "<p>", "exec").co_code
            cand = (ops_a & ops_b) - {c[i] for i in range(0, len(c), 2)}
            d = compile("from zz_c import y", "<p>", "exec").co_code
            cand &= {d[i] for i in range(0, len(d), 2)}
            if len(cand) == 1:
                import_name_op = cand.pop()
    except Exception:
        import_name_op = None

    here = os.path.dirname(os.path.abspath(__file__))
    this_file = __file__
    stdlib_dir = os.path.dirname(os.path.abspath(os.__file__))
    workload = os.environ.get("SBOMTRACE_WORKLOAD", "")
    inject_env = os.environ.get("SBOMTRACE_INJECT_ENV", "1") == "1"
    propagate = {k: v for k, v in os.environ.items() if k.startswith("SBOMTRACE_")}
    propagate["PYTHONPATH"] = os.environ.get("PYTHONPATH", here)

    state = {
        # Loaded before the hooks: interpreter startup, .pth files, and this module.
        "baseline": set(sys.modules),
        "harness_loaded": [],
        "fh": None,
        "pid": None,
        "seq": 0,
        "finalized": False,
        "seen": set(),
        "exec_seen": set(),
        "main": None,
    }
    try:
        a0 = sys.argv[0] if getattr(sys, "argv", None) else ""
        if a0 and a0 not in ("-c", "-m", "-"):
            state["main"] = os.path.realpath(os.path.abspath(a0))
    except Exception:
        pass
    guard = _thread._local()
    lock = _thread.allocate_lock()

    def _thread_name():
        th = sys.modules.get("threading")
        if th is not None:
            try:
                return th.current_thread().name
            except Exception:
                pass
        return "tid-%d" % _thread.get_ident()

    def _open():
        os.makedirs(_OUT_DIR, exist_ok=True)
        pid = os.getpid()
        path = os.path.join(_OUT_DIR, "trace-%d-%d.jsonl" % (pid, time.time_ns()))
        state["fh"] = open(path, "a", buffering=1, encoding="utf-8", errors="backslashreplace")
        state["pid"] = pid
        state["seq"] = 0
        state["finalized"] = False
        _emit({
            "kind": "header",
            "pid": pid,
            "ppid": os.getppid(),
            "executable": sys.executable,
            "argv": list(sys.argv) if hasattr(sys, "argv") else [],
            "python": sys.version.split()[0],
            "prefix": sys.prefix,
            "base_prefix": sys.base_prefix,
            "workload": workload,
            "cwd": os.getcwd(),
            "harness_loaded": state["harness_loaded"],
        })

    def _emit(rec):
        with lock:
            fh = state["fh"]
            if fh is None:
                return
            state["seq"] += 1
            rec["seq"] = state["seq"]
            rec["t"] = time.monotonic_ns()
            try:
                fh.write(_enc(rec) + "\n")
            except Exception:
                pass

    def _in_importlib(code):
        fn = code.co_filename
        return fn.startswith("<frozen importlib") or fn.startswith("<frozen zipimport")

    def _callsite():
        """Return (immediate caller, first non-stdlib caller, mechanism)."""
        via = None
        caller = None
        user = None
        f = sys._getframe(1)
        while f is not None:
            code = f.f_code
            fn = code.co_filename
            if fn == this_file or _in_importlib(code):
                f = f.f_back
                continue
            if caller is None:
                if fn.endswith(os.sep + "importlib" + os.sep + "__init__.py") and code.co_name == "import_module":
                    via = "importlib.import_module"
                    f = f.f_back
                    continue
                caller = {"file": fn, "line": f.f_lineno, "func": code.co_name}
                if via is None:
                    via = "__import__"
                    try:
                        if import_name_op is not None and code.co_code[f.f_lasti] == import_name_op:
                            via = "import_statement"
                    except Exception:
                        pass
            if not fn.startswith(stdlib_dir) and not fn.startswith("<"):
                user = {"file": fn, "line": f.f_lineno, "func": code.co_name}
                break
            f = f.f_back
        return caller, user, via

    def _inside_import_system():
        # True when the current exec() is the import system executing a module it
        # has registered (normal import or importlib.reload).
        f = sys._getframe(2)
        depth = 0
        while f is not None and depth < 25:
            code = f.f_code
            if code.co_filename == "<frozen importlib._bootstrap>" and code.co_name in ("_load_unlocked", "_exec", "_load"):
                return True
            f = f.f_back
            depth += 1
        return False

    def _is_python(exe):
        base = os.path.basename(str(exe or ""))
        return base.startswith("python") or base == os.path.basename(sys.executable)

    def _record_process(event, exe, argv, env):
        argv = [str(a) for a in (argv if isinstance(argv, (list, tuple)) else [argv])]
        exe = exe or (argv[0] if argv else "")
        rec = {"kind": "process", "event": event, "executable": str(exe), "argv": argv}
        if _is_python(exe) or (argv and _is_python(argv[0])):
            rec["python_child"] = True
            flags = [a for a in argv[1:4] if a.startswith("-")]
            if any(("I" in a or "E" in a) and not a.startswith("--") for a in flags):
                rec["untraced_reason"] = "isolated (-I) or -E mode ignores PYTHONPATH"
        else:
            rec["python_child"] = False
        if env is not None:
            missing = "SBOMTRACE_OUT" not in env
            if missing and inject_env and hasattr(env, "__setitem__"):
                try:
                    for k, v in propagate.items():
                        env[k] = v
                    rec["env_injected"] = True
                    missing = False
                except Exception:
                    pass
            if missing:
                rec.setdefault("untraced_reason", "explicit env without tracer variables")
        caller, user, _ = _callsite()
        rec["caller"] = caller
        rec["user_caller"] = user
        _emit(rec)

    def _record_import(name, source):
        # Each (name, source) pair is reported once per process, so the sources
        # can be compared in an ablation.
        key = (name, source)
        if key in state["seen"]:
            return
        state["seen"].add(key)
        caller, user, via = _callsite()
        _emit({"kind": "import", "module": name, "via": via, "source": source,
               "caller": caller, "user_caller": user, "thread": _thread_name()})

    def _record_exec(code):
        fn = getattr(code, "co_filename", None)
        if not isinstance(fn, str) or not os.path.isabs(fn) or fn in state["exec_seen"]:
            return
        if state["main"] and os.path.realpath(fn) == state["main"]:
            state["exec_seen"].add(fn)  # the interpreter running the entry script
            return
        if _inside_import_system():
            return
        state["exec_seen"].add(fn)
        caller, user, _ = _callsite()
        _emit({"kind": "exec_file", "file": fn, "caller": caller, "user_caller": user,
               "thread": _thread_name()})

    class _Observer:
        """Passive sys.meta_path entry: records the request, never finds anything."""

        @staticmethod
        def find_spec(name, path=None, target=None):
            if getattr(guard, "busy", False) or state["pid"] != os.getpid():
                return None
            guard.busy = True
            try:
                _record_import(name, "meta_path")
            except Exception:
                pass
            finally:
                guard.busy = False
            return None

    def _hook(event, args):
        if _OUT_DIR is None or getattr(guard, "busy", False):
            return
        if state["pid"] != os.getpid():
            return  # forked child before after_in_child ran; ignore
        guard.busy = True
        try:
            if event == "import":
                _record_import(args[0], "audit")
            elif event == "exec":
                _record_exec(args[0])
            elif event == "subprocess.Popen":
                exe, argv, _cwd, env = args
                _record_process(event, exe, argv, env)
            elif event == "os.exec":
                path, argv, env = args
                _record_process(event, path, argv, env)
            elif event == "os.posix_spawn":
                path, argv, env = args
                _record_process(event, path, argv, env)
            elif event == "os.spawn":
                _mode, path, argv, env = args
                _record_process(event, path, argv, env)
            elif event == "os.system":
                _record_process(event, None, [args[0]], None)
            elif event == "ctypes.dlopen":
                if args[0] is not None:  # dlopen(NULL) is the main program
                    _emit({"kind": "native", "library": str(args[0])})
        except Exception:
            pass
        finally:
            guard.busy = False

    def _snapshot(reason):
        if state["finalized"] or state["pid"] != os.getpid():
            return
        state["finalized"] = True
        harness = set(state["harness_loaded"])
        mods = []
        for name, mod in list(sys.modules.items()):
            if mod is None:
                continue
            spec = getattr(mod, "__spec__", None)
            file_ = getattr(mod, "__file__", None)
            locs = None
            if spec is not None and spec.submodule_search_locations is not None:
                try:
                    locs = [str(p) for p in spec.submodule_search_locations]
                except Exception:
                    locs = None
            pre = name in state["baseline"]
            mods.append({
                "module": name,
                "file": file_ if isinstance(file_, str) else None,
                "origin": getattr(spec, "origin", None) if spec is not None else None,
                "locations": locs,
                "preloaded": pre,
                "preloaded_by": ("harness" if name in harness else "startup") if pre else None,
            })
        _emit({"kind": "snapshot", "reason": reason, "modules": mods})
        try:
            state["fh"].flush()
        except Exception:
            pass

    def _after_fork_child():
        # The child inherits the parent's modules; only new loads are attributed to it.
        state["baseline"] = set(sys.modules)
        state["seen"] = set()
        state["exec_seen"] = set()
        _open()

    _real_exit = os._exit

    def _exit_wrapper(code):
        try:
            _snapshot("os._exit")
        finally:
            _real_exit(code)

    import atexit  # built-in module, no file

    state["harness_loaded"] = sorted(set(sys.modules) - _PRE_HARNESS - {"sitecustomize"})
    state["baseline"] = set(sys.modules)
    _open()
    sys.addaudithook(_hook)  # PEP 578: cannot be removed by workload code
    sys.meta_path.insert(0, _Observer)
    atexit.register(_snapshot, "atexit")
    os.register_at_fork(after_in_child=_after_fork_child)
    os._exit = _exit_wrapper

    # Chain to any sitecustomize the target environment ships, so we do not
    # change the workload's behaviour by shadowing it. Uses the frozen importlib
    # that the interpreter has already loaded.
    try:
        import _frozen_importlib as _bs
        import _frozen_importlib_external as _bse
        rest = [p for p in sys.path if os.path.abspath(p or ".") != here]
        spec = _bse.PathFinder.find_spec("sitecustomize", rest)
        if spec is not None and spec.loader is not None:
            _emit({"kind": "note", "msg": "chained sitecustomize", "origin": spec.origin})
            mod = _bs.module_from_spec(spec)
            spec.loader.exec_module(mod)
    except Exception as exc:  # pragma: no cover
        _emit({"kind": "note", "msg": "chained sitecustomize failed: %r" % (exc,)})


if _OUT_DIR:
    _install()
