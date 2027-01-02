"""Run the static checker for each selected script and report a CI summary."""

import glob
import html
import json
import os
import subprocess
from pathlib import Path

from gk.sarif import build_sarif_report


def cell(value: str) -> str:
    """Keep arbitrary filenames inside a single Markdown table cell."""
    return html.escape(value).replace("|", "&#124;").replace("\\", "&#92;").replace(
        "\n", "&#10;"
    ).replace("\r", "&#13;").replace("`", "&#96;").replace("[", "&#91;").replace("]", "&#93;")


def main() -> int:
    flag = os.environ["GK_FAIL_ON_WARNINGS"].lower()
    if flag not in {"true", "false"}:
        print("fail-on-warnings must be true or false")
        return 1

    sarif_file = os.environ.get("GK_SARIF_FILE", "").strip()
    sarif_entries = []

    rows = ["| File | Result | Errors | Warnings |",
            "| --- | --- | ---: | ---: |"]
    paths = set()
    failed = False
    for pattern in os.environ["GK_CHECK_PATHS"].splitlines():
        if not pattern.strip():
            continue
        matches = {Path(path).absolute() for path in glob.glob(pattern.strip(), recursive=True)
                   if Path(path).is_file()}
        if not matches:
            rows.append(f"| {cell(pattern)} | No matching files | — | — |")
            failed = True
        paths.update(matches)
    if not paths:
        failed = True
        rows.append("| — | No files selected | — | — |")

    for path in sorted(paths):
        name = os.path.relpath(path)
        result = subprocess.run(["gk", "check", "--json", str(path)],
                                capture_output=True, text=True)
        try:
            report = json.loads(result.stdout)
            errors = report["error_count"]
            warnings = report["warning_count"]
            diagnostics = report.get("diagnostics", [])
        except (ValueError, KeyError, TypeError):
            # Syntax errors, file errors and CLI failures may have no JSON diagnostics.
            print("Checker failed for " + json.dumps(name) + ": "
                  + json.dumps(result.stderr or result.stdout))
            rows.append(f"| {cell(name)} | Fail (checker error) | — | — |")
            failed = True
            continue
        if sarif_file:
            sarif_entries.append((name, diagnostics))
        passed = result.returncode == 0 and errors == 0 and (flag == "false" or warnings == 0)
        failed |= not passed
        print("Checker result: " + json.dumps(report, ensure_ascii=True))
        rows.append(f"| {cell(name)} | {'Pass' if passed else 'Fail'} | {errors} | {warnings} |")

    if sarif_file:
        sarif_path = Path(sarif_file)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_report = build_sarif_report(sarif_entries)
        sarif_path.write_text(json.dumps(sarif_report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote SARIF 2.1.0 report to {sarif_path}")

    summary = "\n".join(["## gk check", *rows, ""])
    print(summary)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(summary + "\n")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
