import os
if os.environ.get("DEMO_FAST") == "1":
    import attr
    print("fast path", attr.__name__)
else:
    print("slow path")
