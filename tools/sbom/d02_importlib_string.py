import importlib
name = "date" + "util" + ".parser"          # string built at runtime
mod = importlib.import_module(name)
print(mod.parse("2026-11-05").year)
