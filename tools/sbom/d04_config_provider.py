import importlib, json, os
cfg = json.load(open(os.path.join(os.path.dirname(__file__), "providers.json")))
provider = importlib.import_module(cfg["registry"][cfg["provider"]])  # registry-selected provider
print(provider.__name__)
