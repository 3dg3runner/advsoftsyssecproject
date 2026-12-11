import threading
def worker():
    import toml                         # deferred import inside a worker thread
    print(toml.dumps({"a": 1}).strip())
t = threading.Thread(target=worker); t.start(); t.join()
