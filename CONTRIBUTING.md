# Contributing to gk

Thanks for helping make `gk` a safer scripting language. Bug reports, docs fixes,
new examples, and small focused PRs are all welcome — you do not need to be a
compiler or security expert to start.

- New here? Look for the [`good first issue`](https://github.com/kukrejaagirish/gk/labels/good%20first%20issue) label.
- Bigger items are labelled [`help wanted`](https://github.com/kukrejaagirish/gk/labels/help%20wanted).
- Questions and ideas: open an issue with the feature request template.

## Local setup

`gk` requires Python 3.10+ and has **zero third-party runtime dependencies** —
everything is in the standard library. Please keep it that way.

```bash
git clone https://github.com/kukrejaagirish/gk.git
cd gk
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
gk --version
```

Install straight from GitHub if you only want to try it:

```bash
pip install git+https://github.com/kukrejaagirish/gk
```

Smoke test the CLI without installing anything:

```bash
python3 -m gk.cli run examples/hello.gk
python3 -m gk.cli check examples/hello.gk
```

The repo also ships a `gk-check` pre-commit hook (`.pre-commit-hooks.yaml`); see the README for how to consume it.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

Run a single test while iterating:

```bash
python3 -m unittest tests.test_gk.TestGkV1Core.test_sanitize_allows_sink -v
```

Tests live in `tests/test_gk.py` and use `unittest` only. The helpers `run_code()`
and `check_code()` execute or statically check an inline `.gk` snippet — most new
tests should be a few lines using those.

## Running the static checker

These are the exact commands CI runs, so run them before pushing:

```bash
gk check examples/hello.gk
gk check examples/taint_demo.gk
gk check examples/cap_demo.gk
gk check examples/loops_and_data.gk

# Machine-readable diagnostics for CI / tooling
gk check --json examples/unsafe_ci_demo.gk

# Refuse to execute a script that fails static checks
gk run --strict examples/loops_and_data.gk
```

`gk check` exits with code `1` when there are errors (`TAINTED_SINK`, `MISSING_CAP`)
and `0` otherwise, so it can gate a build directly. `examples/unsafe_ci_demo.gk`
is *supposed* to fail — it is the negative fixture. For guidance on sanitizing each sink (and runnable examples under `examples/sanitizers/`), see [`docs/sanitizers.md`](docs/sanitizers.md).

## Code style

- Python 3.10+, standard library only. No new dependencies in `pyproject.toml`
  without maintainer agreement.
- Type hints on public functions and methods; `dataclasses` for AST nodes and
  diagnostics (see `gk/ast_nodes.py` and `gk/checker.py`).
- 4-space indentation, f-strings, readable lines (~100 columns is a good target).
- Error codes are `SCREAMING_SNAKE_CASE` (`TAINTED_SINK`, `MISSING_CAP`,
  `UNUSED_CAP`) and diagnostics carry `line`/`col` so spans stay useful.
- Keep modules single-purpose: lexer, parser, AST, checker, interpreter, CLI.
  Static analysis belongs in `gk/checker.py`, runtime enforcement in
  `gk/interpreter.py` — do not blur the two.
- Every behaviour change needs a test in `tests/test_gk.py`.
- If a change touches the CLI, flags, or the security model, update `README.md`
  and `ARCHITECTURE.md` in the same PR.

## Pull requests

1. Fork the repo and branch from `main` (`fix/...`, `feat/...`, `docs/...`).
2. Keep the PR focused on one logical change; split unrelated cleanups out.
3. Run the suite and the checker locally:

   ```bash
   python3 -m unittest discover -s tests -v
   gk check examples/hello.gk && gk check examples/taint_demo.gk
   ```

4. Reference the issue you are closing (`Fixes #12`) and fill in the checklist.

### PR checklist

- [ ] `python3 -m unittest discover -s tests -v` passes
- [ ] New or changed behaviour is covered by a test
- [ ] `gk check` still passes on the safe files in `examples/`
- [ ] No new runtime dependencies
- [ ] Docs (`README.md` / `ARCHITECTURE.md`) updated if CLI or semantics changed
- [ ] Commit message says *why*, not just *what*

## Where good first issues live

- [`good first issue`](https://github.com/kukrejaagirish/gk/labels/good%20first%20issue) —
  self-contained, with acceptance criteria in the issue body.
- [`help wanted`](https://github.com/kukrejaagirish/gk/labels/help%20wanted) —
  larger work the maintainer would like help with.

Starter tracks that are always useful: a reusable CI action for `gk check`,
sanitizer docs and examples, a Rust/C++ C ABI sample under `examples/`, and
pre-commit hook support.

## Reporting bugs and security issues

Use the templates in `.github/ISSUE_TEMPLATE/`. Include your `gk --version`,
Python version, OS, and a minimal `.gk` repro.

Please **do not** open a public issue for a vulnerability. Use the repository's
**Security → Report a vulnerability** tab so it can be handled privately.

## License

By contributing you agree that your work is licensed under the MIT License
(see [`LICENSE`](LICENSE)).
