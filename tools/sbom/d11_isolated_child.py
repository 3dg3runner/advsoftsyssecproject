import subprocess, sys
# -I ignores PYTHONPATH, so the tracer bootstrap is not loaded in this child (known limitation).
subprocess.run([sys.executable, "-I", "-c", "import colorama; print('isolated child')"], check=True)
