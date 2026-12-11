from importlib.metadata import entry_points
for ep in entry_points(group="demo.plugins"):   # plugin discovery via entry points
    print(ep.name, ep.load()().run())
