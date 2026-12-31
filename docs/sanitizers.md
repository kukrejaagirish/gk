# Taint Sanitizers per Sink

In `gk`, every value originating from external input (`tainted(...)`), file reads (`read_file()`), network responses (`http_get()`), or foreign function calls (`ffi_call(...)`) carries a taint flag (`tainted=True`) together with its origin. Taint propagates through assignments, string/binary operations, function calls, and inside arrays and maps. Both the static analyzer (`gk check`) and the runtime interpreter (`gk run`) refuse to pass tainted data into sensitive sinks until it has crossed a sanitization boundary.

> **Important warning:** Generic `sanitize(x)` is a **programmer assertion**, not a validator. It clears the taint flag unconditionally without inspecting the contents of `x`. Passing unvalidated user input through `sanitize()` silences `TAINTED_SINK` and shifts the entire security responsibility onto you. Prefer the typed validators (`sanitize_shell()`, `sanitize_path()`) whenever available, and validate explicitly before calling `sanitize()` on sinks that do not yet have a built-in validator.

## Sinks and Current Sanitizers

| Sink | Capability | Primary Risk | Sanitizer |
| --- | --- | --- | --- |
| `exec(cmd)` | `cap exec` | Shell injection | `sanitize_shell(cmd)` (built-in validator) |
| `read_file(path)` | `cap fs` | Path traversal | `sanitize_path(path)` (built-in validator) |
| `http_get(url)` | `cap net` | SSRF / redirect abuse | Validate scheme & host allowlist, then `sanitize(url)` (`sanitize_url()` planned) |

`sanitize_shell()` and `sanitize_path()` validate their argument at runtime and raise `SecurityError` on dangerous input. The static checker (`gk check`) treats both as returning clean (untainted) values, while `read_file()` and `http_get()` continue to taint their return values because external responses are untrusted.

> **Demo mode & capability model note:** In the current pure-Python reference interpreter, `exec()`, `read_file()`, and `http_get()` execute in safe simulated mode (`[sim:exec]`, `[sim:read_file]`, `[sim:http_get]`). Capability statements (`cap exec`, `cap fs`, `cap net`) are currently self-declared by the script for CI auditing and runtime checks; host/CLI-enforced capability policy flags are planned on the roadmap.

## Per-Sink Guidance

### 1. `exec(cmd)` — Shell injection (`cap exec`)

`sanitize_shell()` rejects empty strings, null bytes, newlines/carriage returns, and shell metacharacters (`;`, `|`, `&`, `` ` ``, `$`, `>`, `<`, `(`, `)`, `{`, `}`, `\`, `*`, `?`, `!`, `'`, `"`).

**Don't do this** (`examples/sanitizers/unsafe_sink.gk`):

```gk
cap exec

let raw = tainted("ls -la")
print exec(raw)
```

**Do this instead** (`examples/sanitizers/safe_shell.gk`):

```gk
cap exec

let raw = tainted("echo hello")
let clean = sanitize_shell(raw)
print exec(clean)
```

Verify:

```bash
gk check examples/sanitizers/safe_shell.gk
gk run examples/sanitizers/safe_shell.gk
```

### 2. `read_file(path)` — Path traversal (`cap fs`)

`sanitize_path()` rejects empty strings, null bytes, backslashes (`\`), absolute paths (leading `/` or Windows drive prefixes like `C:`), and any `..` path traversal segment.

**Don't do this:**

```gk
cap fs

let raw = tainted("../etc/passwd")
print read_file(raw)
```

**Do this instead** (`examples/sanitizers/safe_path.gk`):

```gk
cap fs

let raw = tainted("logs/app.log")
let clean = sanitize_path(raw)
print read_file(clean)
```

Verify:

```bash
gk check examples/sanitizers/safe_path.gk
gk run examples/sanitizers/safe_path.gk
```

### 3. `http_get(url)` — SSRF / redirect abuse (`cap net`)

`gk` does not yet ship a built-in `sanitize_url()` validator. Before calling `sanitize()` on an untrusted URL, validate in your code that the scheme is `https://` (or `http://` only if intended), the host matches an explicit allowlist, and private/loopback/link-local IP ranges and unexpected redirects are rejected. Remember that `sanitize(raw)` itself performs no check.

**Don't do this:**

```gk
cap net

let raw = tainted("http://169.254.169.254/latest/meta-data/")
print http_get(raw)
```

**Do this instead** (`examples/sanitizers/safe_url.gk`):

```gk
# Safe network sink pattern: validate scheme/host allowlist before sanitize()
# Note: sanitize() is an assertion, not a validator. Always validate before asserting clean.
cap net

let raw = tainted("https://example.com/health")
let clean = sanitize(raw)
print http_get(clean)
```

Verify:

```bash
gk check examples/sanitizers/safe_url.gk
gk run examples/sanitizers/safe_url.gk
```

## Negative Example Output (`[TAINTED_SINK]`)

Running `gk check` on `examples/sanitizers/unsafe_sink.gk` exits with code `1` and emits:

```text
examples/sanitizers/unsafe_sink.gk:5:7: error [TAINTED_SINK] Tainted data (origin: external) may reach sink 'exec()'. Use sanitize(...) first.
  | print exec(raw)
  |       ^

Summary: 1 error(s), 0 warning(s)
```
