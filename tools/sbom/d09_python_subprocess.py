import os, subprocess, sys
# Like an MCP stdio client: launch a tool server with a minimal, explicit environment.
env = {"PATH": os.environ.get("PATH", "")}
subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "child_yaml.py")], env=env, check=True)
subprocess.run(["echo", "non-python tool"], check=True)
