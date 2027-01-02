import json
import pprint
import sys
from pathlib import Path
from typing import List, Optional, Set, Tuple
from . import __version__
from .lexer import LexError, tokenize
from .parser import ParseError, parse_source
from .interpreter import Interpreter, GkRuntimeError
from .checker import check_program, format_diagnostic
from .sarif import build_sarif_report

VALID_CAPS: Set[str] = {"fs", "net", "exec"}


def _print_error_with_span(kind: str, exc: Exception, filepath: Path, source_lines) -> None:
    line = getattr(exc, "line", 0)
    col = getattr(exc, "col", 0)
    if line and 1 <= line <= len(source_lines):
        print(f"{filepath}:{line}:{col}: {kind}: {exc}", file=sys.stderr)
        print(f"  | {source_lines[line - 1]}", file=sys.stderr)
        print(f"  | {' ' * max(col - 1, 0)}^", file=sys.stderr)
    else:
        print(f"{kind}: {exc}", file=sys.stderr)


def _parse_cap_values(raw: str, flag_name: str, allow_none: bool) -> Set[str]:
    parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError(f"{flag_name} requires a capability name ({', '.join(sorted(VALID_CAPS))}" + (", or none)" if allow_none else ")"))
    if allow_none and parts == ["none"]:
        return set()
    invalid = [p for p in parts if p not in VALID_CAPS]
    if invalid:
        raise ValueError(
            f"unknown capability {invalid[0]!r} for {flag_name}; valid options: {', '.join(sorted(VALID_CAPS))}"
            + (", none" if allow_none else "")
        )
    return set(parts)


def _parse_args(raw_args: List[str]) -> Tuple[Set[str], List[str], Optional[Set[str]], Set[str]]:
    flags: Set[str] = set()
    paths: List[str] = []
    allowed_caps: Optional[Set[str]] = None
    denied_caps: Set[str] = set()

    i = 0
    while i < len(raw_args):
        arg = raw_args[i]
        if arg == "--allow-cap":
            if i + 1 >= len(raw_args):
                raise ValueError("--allow-cap requires a value (e.g. fs, net, exec, or none)")
            parsed = _parse_cap_values(raw_args[i + 1], "--allow-cap", allow_none=True)
            allowed_caps = parsed if allowed_caps is None else allowed_caps | parsed
            i += 2
            continue
        if arg.startswith("--allow-cap="):
            parsed = _parse_cap_values(arg.split("=", 1)[1], "--allow-cap", allow_none=True)
            allowed_caps = parsed if allowed_caps is None else allowed_caps | parsed
            i += 1
            continue
        if arg == "--deny-cap":
            if i + 1 >= len(raw_args):
                raise ValueError("--deny-cap requires a value (e.g. fs, net, or exec)")
            denied_caps |= _parse_cap_values(raw_args[i + 1], "--deny-cap", allow_none=False)
            i += 2
            continue
        if arg.startswith("--deny-cap="):
            denied_caps |= _parse_cap_values(arg.split("=", 1)[1], "--deny-cap", allow_none=False)
            i += 1
            continue
        if arg.startswith("--"):
            flags.add(arg)
            i += 1
            continue
        paths.append(arg)
        i += 1

    return flags, paths, allowed_caps, denied_caps


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    if len(args) == 1 and args[0] in ("--version", "-V"):
        print(f"gk {__version__}")
        return 0

    if len(args) < 2 or args[0] not in ("run", "check", "ast", "tokens"):
        print(
            "usage: gk <run [--strict] [--allow-cap CAPS] [--deny-cap CAPS]|"
            "check [--json|--sarif] [--allow-cap CAPS] [--deny-cap CAPS]|ast|tokens> <file.gk>",
            file=sys.stderr,
        )
        print("       gk --version", file=sys.stderr)
        return 2

    cmd = args[0]
    try:
        flags, paths, allowed_caps, denied_caps = _parse_args(args[1:])
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not paths:
        print(f"usage: gk {cmd} <file.gk>", file=sys.stderr)
        return 2

    filepath = Path(paths[0])
    if not filepath.exists():
        print(f"error: file not found: {filepath}", file=sys.stderr)
        return 1

    source = filepath.read_text(encoding="utf-8")
    source_lines = source.splitlines()

    if cmd == "tokens":
        try:
            for tok in tokenize(source):
                print(tok)
        except LexError as exc:
            _print_error_with_span("lex error", exc, filepath, source_lines)
            return 1
        return 0

    try:
        program = parse_source(source)
    except (LexError, ParseError) as exc:
        _print_error_with_span("syntax error", exc, filepath, source_lines)
        return 1

    if cmd == "ast":
        pprint.pprint(program)
        return 0

    if cmd == "check":
        if "--json" in flags and "--sarif" in flags:
            print("error: --json and --sarif are mutually exclusive", file=sys.stderr)
            return 2
        diags = check_program(program, allowed_caps=allowed_caps, denied_caps=denied_caps)
        errors = [d for d in diags if d.severity == "error"]
        if "--json" in flags:
            payload = {
                "file": str(filepath),
                "ok": len(errors) == 0,
                "error_count": len(errors),
                "warning_count": len(diags) - len(errors),
                "diagnostics": [d.to_dict() for d in diags],
            }
            print(json.dumps(payload, indent=2))
        elif "--sarif" in flags:
            sarif_report = build_sarif_report([(str(filepath), diags)])
            print(json.dumps(sarif_report, indent=2))
        else:
            for d in diags:
                print(format_diagnostic(d, str(filepath), source_lines))
            if not diags:
                print(f"{filepath}: ok (no static taint or capability issues)")
            else:
                print(f"\nSummary: {len(errors)} error(s), {len(diags) - len(errors)} warning(s)")
        return 1 if errors else 0

    if "--strict" in flags:
        diags = check_program(program, allowed_caps=allowed_caps, denied_caps=denied_caps)
        errors = [d for d in diags if d.severity == "error"]
        if errors:
            for d in diags:
                print(format_diagnostic(d, str(filepath), source_lines), file=sys.stderr)
            return 1

    interp = Interpreter(allowed_caps=allowed_caps, denied_caps=denied_caps)
    try:
        out = interp.run(program)
    except GkRuntimeError as exc:
        _print_error_with_span("gk error", exc, filepath, source_lines)
        return 1

    for line in out:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
