# gk (gk-lang)

![gk CI](https://github.com/kukrejaagirish/gk/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![PyPI](https://img.shields.io/pypi/v/gk-lang)
![Release](https://img.shields.io/github/v/release/kukrejaagirish/gk)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)
![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-0b0f14.svg)
[![Try in Browser](https://img.shields.io/badge/playground-Try%20in%20Browser-2ea44f.svg)](https://kukrejaagirish.github.io/gk/playground.html)

**A minimalist, security-first scripting language by Girish Ramesh Kukreja where untrusted data is tainted by default, privileged effects require explicit capability gates, and unsafe flows fail both in CI and at runtime.**

⚡ **Try in Browser (zero install):** [Interactive Playground](https://kukrejaagirish.github.io/gk/playground.html) · 🌐 **Project site & docs:** [https://kukrejaagirish.github.io/gk/](https://kukrejaagirish.github.io/gk/) · 📝 **Technical deep-dive:** [Hashnode article](https://girishkukreja.hashnode.dev/scripting-languages-bolt-security-on-afterward-so-i-built-gk-with-taint-tracking-and-capability-gates) · 📦 **PyPI:** [`gk-lang`](https://pypi.org/project/gk-lang/)

> *Note:* `gk` (`gk-lang`) is a security-first scripting language focused on taint tracking, capability gates, and static analysis (`gk check`). It is unrelated to Charles Hall's `cmh25/gk` k-style array programming language.

Try it in one command (zero external dependencies):

```bash
pip install gk-lang
gk check app.gk
gk run --strict app.gk
```

> **Status:** v0.2.3 (pure-Python reference interpreter + static analyzer, zero external dependencies). Built-in privileged sinks (`exec()`, `read_file()`, `http_get()`) currently run in **safe simulated demo mode** (`[sim:exec]`, `[sim:read_file]`, `[sim:http_get]`) without executing real OS commands, disk reads, or HTTP requests. Capabilities (`cap`) are enforced both against script declarations and host CLI policies (`--allow-cap fs,net`, `--allow-cap none`, `--deny-cap exec`), so untrusted scripts cannot self-grant privileged effects.

## Why gk

Most scripting languages treat security as an afterthought bolted on with linters or containers. `gk` builds three guarantees straight into the language and CLI:

1. **Static taint & capability checker (`gk check`)**: catch tainted flows into sensitive sinks (`exec()`, `read_file()`, `http_get()`), missing `cap` declarations, and unused least-privilege warnings **before execution**. Supports `--json` and non-zero exit codes for CI/GitHub Actions.
2. **Runtime taint tracking by default**: values from untrusted inputs and foreign FFI calls carry a `tainted` flag at runtime (including element-level tracking inside arrays and maps). Sensitive sinks block tainted data until it passes through a sanitizer (`sanitize_shell()`, `sanitize_path()`, or `sanitize()`). See [`docs/sanitizers.md`](docs/sanitizers.md).
3. **Explicit + host-enforced capability gates**: privileged effects require top-level `cap` declarations (`cap fs`, `cap net`, `cap exec`) **and** can be locked down by the host via `--allow-cap` / `--deny-cap` in both `gk check` and `gk run`.
4. **Clean general-purpose core**: variables, reassignment, functions, `if`/`else`, `while`, `for ... in ...`, `break`/`continue`, arrays, maps, `range()`, boolean operators (`&&`, `||`, `!`), and `line:col` error spans.
5. **C ABI interop roadmap**: designed around one shared IR targeting C, C++, Rust, Python, and R over the C ABI. See [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`examples/c_lib/`](examples/c_lib/).

## Live Terminal Demos

### 1. Host-Enforced Capability Policy (v0.2.2)

![gk v0.2.2 host-enforced capability policy demo](docs/images/08-host-capability-policy.svg)

### 2. Static Taint & Capability Checker (v0.2.0)

![gk check static taint and capability analyzer](docs/images/05-static-checker-ci.png)

### 3. Loops, Arrays, Maps & Element-Level Taint Tracking (v0.2.0)

![gk v0.2 loops maps and tests demo](docs/images/06-loops-and-data.png)

### 4. Hello World & C ABI FFI (foreign outputs tainted by default)

![gk hello and C ABI FFI demo](docs/images/01-hello-and-c-ffi.png)

### 5. Runtime Taint Tracking (sanitized allowed vs raw sink blocked)

![gk taint tracking demo](docs/images/02-taint-tracking.png)

### 6. Capability-Gated Effects (`cap fs` required for file reads)

![gk capability gates demo](docs/images/03-capability-gates.png)

### 7. Unit Tests & AST Inspector

![gk tests and AST inspector](docs/images/04-tests-and-ast.png)

### 8. Windows CMD (`pip install gk-lang` v0.2.1 from PyPI)

![gk check running on Windows CMD from PyPI](docs/images/07-windows-cmd-check.png)

## Quick start

Install locally (editable mode):

```bash
git clone https://github.com/kukrejaagirish/gk.git
cd gk
pip install -e .
```

Run static checks and scripts:

```bash
gk --version
gk check examples/unsafe_ci_demo.gk
gk check --json examples/unsafe_ci_demo.gk
gk run --strict examples/loops_and_data.gk
gk run examples/hello.gk
gk ast examples/hello.gk
gk tokens examples/hello.gk
```

Run without installing:

```bash
python3 -m gk.cli check examples/unsafe_ci_demo.gk
python3 -m gk.cli run examples/loops_and_data.gk
```

Run tests:

```bash
python3 -m unittest discover -s tests -v
```

## Example: Catch bugs before execution

```gk
cap exec
cap fs

let raw = ffi_call("py:upper", "whoami")
print exec(raw)
print http_get("https://example.com/health")
```

Running `gk check examples/unsafe_ci_demo.gk` exits with code `1` and reports:

- `error [TAINTED_SINK]`: tainted data from `ffi:py:upper` reaches `exec()`
- `error [MISSING_CAP]`: missing `cap net` for `http_get()`
- `warning [UNUSED_CAP]`: `cap fs` declared but never used

## Host-Enforced Capability Policy

Untrusted scripts cannot bypass the host policy by writing `cap exec` at the top of the file:

```bash
# Allow only filesystem reads (blocks exec and net even if declared in script)
gk check --allow-cap fs app.gk
gk run --strict --allow-cap fs app.gk

# Zero-capability sandbox mode
gk run --allow-cap none app.gk

# Explicitly block exec while permitting everything else declared
gk run --deny-cap exec app.gk
```

Static checks report `error [POLICY_DENIED_CAP]` with exit code `1` before execution, and runtime calls raise `SecurityError`.

## GitHub Actions

Use the composite action to check scripts without executing them:

```yaml
- uses: actions/checkout@v4
- uses: kukrejaagirish/gk@main
  with:
    paths: "scripts/**/*.gk"
```

The action installs `gk` from the selected action revision and checks every
matching file with `gk check --json`. Inputs:

- `paths` (default: `examples/*.gk`): a file path or glob relative to the
  checkout; use a YAML multiline string to supply one pattern per line.
  Recursive globs (`**`) are supported; unmatched patterns fail the action.
- `python-version` (default: `3.11`): Python version for the checker (3.10+).
- `fail-on-warnings` (default: `false`): set to `"true"` to fail on warnings
  as well as errors.

The action always fails on checker errors, and writes a Job Summary with
the result and diagnostic counts for each file. The checker never runs the scripts.

## pre-commit hook

`gk` ships a [pre-commit](https://pre-commit.com) hook that runs `gk check` on
staged `.gk` files, so a `TAINTED_SINK` or `MISSING_CAP` error fails the commit
before the script ever runs. Add it to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/kukrejaagirish/gk
    rev: v0.2.3  # bump as new releases are cut
    hooks:
      - id: gk-check
```

Pre-commit builds the hook in its own Python environment, which must
provide Python 3.10 or newer, as `gk` requires. Every staged `.gk` file is
checked, and the hook exits non-zero if any of them has errors.

## Layout

```text
gk/
  lexer.py        Tokenizer with line/column positions
  ast_nodes.py    Typed AST dataclasses
  parser.py       Recursive-descent parser (loops, arrays, maps, ops)
  checker.py      Static taint & capability analyzer (`gk check`, `--json`, `--sarif`)
  sarif.py        SARIF 2.1.0 report formatter for GitHub Code Scanning
  interpreter.py  Tree-walk interpreter with element-level taint & caps
  ffi_bridge.py   Minimal Python/C ABI bridge (foreign outputs tainted)
  cli.py          CLI (`run [--strict]`, `check [--json|--sarif]`, `ast`, `tokens`)
examples/
  hello.gk
  taint_demo.gk
  cap_demo.gk
  loops_and_data.gk
  unsafe_ci_demo.gk
  sanitizers/     Runnable safe/unsafe sanitizer examples
  c_lib/          Real C shared library sample (Makefile + gk_demo.c)
.github/workflows/
  ci.yml          GitHub Actions workflow running tests + `gk check`
docs/
  .nojekyll       GitHub Pages static hosting marker
  index.html      Landing page with SEO & JSON-LD schema
  robots.txt      Crawler directive
  sitemap.xml     Sitemap for search engines
  sanitizers.md   Per-sink taint sanitizer guide and examples
  images/
    01-hello-and-c-ffi.png
    02-taint-tracking.png
    03-capability-gates.png
    04-tests-and-ast.png
    05-static-checker-ci.png
    06-loops-and-data.png
    07-windows-cmd-check.png
    08-host-capability-policy.svg
tests/
  test_gk.py
ARCHITECTURE.md
pyproject.toml
```

## Roadmap

- **v0.2 (done):** `while`/`for` loops, `break`/`continue`, arrays/maps with element-level taint, `line:col` error spans, static taint & capability checker (`gk check`, `--json`) and `gk run --strict`, GitHub Actions CI workflow, C ABI sample library
- **v0.2.2 / main:** host-enforced CLI capability policy (`--allow-cap`, `--deny-cap`, `POLICY_DENIED_CAP`) + zero-backend Pyodide browser playground
- **v0.3:** shared IR and bytecode VM
- **v0.4:** real Rust `cdylib` and live compiled `.so`/`.dylib` FFI loader in `gk`, plus Python `ctypes` and R `.Call` bridges
- **v0.2.3:** SARIF 2.1.0 output (`gk check --sarif`) + GitHub Action `sarif-file` input for GitHub Code Scanning

## Contributors

Thanks to everyone helping build `gk-lang`: [@kukrejaagirish](https://github.com/kukrejaagirish), [@arry043](https://github.com/arry043), [@ramlokesh05](https://github.com/ramlokesh05), and [@theworker02](https://github.com/theworker02).

If `gk` is useful to you, consider giving the repo a ⭐ and checking [`CONTRIBUTING.md`](CONTRIBUTING.md) to pick up an issue or PR!

## License

MIT — see [`LICENSE`](LICENSE).
