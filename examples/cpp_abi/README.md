# C++ shared library over the C ABI

This example exports the same two symbols as [the C example](../c_lib):
`gk_add` (two signed 32-bit integers, with a representable sum) and
`gk_str_len` (a NUL-terminated byte string; a null pointer returns zero).
`extern "C"` disables C++ name mangling so callers can find both symbols.

## Build

From the repository root, change into this example directory:

```sh
cd examples/cpp_abi
# Linux
g++ -std=c++17 -shared -fPIC -O2 gk_demo.cpp -o libgk_demo.so
nm -D --defined-only libgk_demo.so
# macOS (use instead of the Linux command)
clang++ -std=c++17 -dynamiclib -O2 gk_demo.cpp -o libgk_demo.dylib
# Windows with MinGW-w64 (use instead of the Linux command)
g++ -std=c++17 -shared -O2 gk_demo.cpp -o gk_demo.dll
```

## Call from Python

Run this from the example directory after building for your platform:

```python
import ctypes
import sys
from pathlib import Path

filename = {
    "darwin": "libgk_demo.dylib",
    "win32": "gk_demo.dll",
}.get(sys.platform, "libgk_demo.so")
lib = ctypes.CDLL(str(Path(filename).resolve()))

lib.gk_add.argtypes = [ctypes.c_int32, ctypes.c_int32]
lib.gk_add.restype = ctypes.c_int32
lib.gk_str_len.argtypes = [ctypes.c_char_p]
lib.gk_str_len.restype = ctypes.c_size_t

assert lib.gk_add(19, 23) == 42
assert lib.gk_add(-12, 5) == -7
assert lib.gk_str_len(b"hello") == 5
assert lib.gk_str_len(b"") == 0
assert lib.gk_str_len(None) == 0
```

Python's loader mirrors the argument and result declarations used by
[`gk/ffi_bridge.py`](../../gk/ffi_bridge.py). The current gk interpreter only
loads its allowlisted libc symbols; this sample demonstrates the ABI rather
than adding a new runtime loader.

Every foreign return value is tainted by default in gk. Callers must explicitly
`sanitize()` a value before passing it to a privileged sink; the C ABI does not
provide a trust guarantee.
