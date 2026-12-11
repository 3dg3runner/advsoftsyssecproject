import jaraco.functools                 # PEP 420 namespace package "jaraco"
print(jaraco.functools.compose(str, len)("abc"))
