"""SARIF 2.1.0 formatter for gk static analysis diagnostics.

Produces valid SARIF 2.1.0 JSON suitable for GitHub Code Scanning
(`github/codeql-action/upload-sarif`) and other SARIF consumers.
"""

import os
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple, Union

from . import __version__
from .checker import Diagnostic

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
INFO_URI = "https://github.com/kukrejaagirish/gk"

# Complete rule metadata for every diagnostic code emitted by StaticChecker.
SARIF_RULES: Dict[str, Dict[str, object]] = {
    "POLICY_DENIED_CAP": {
        "id": "POLICY_DENIED_CAP",
        "name": "PolicyDeniedCapability",
        "shortDescription": {
            "text": "Privileged sink capability is denied by host policy."
        },
        "defaultConfiguration": {"level": "error"},
        "helpUri": f"{INFO_URI}#static-checker",
    },
    "MISSING_CAP": {
        "id": "MISSING_CAP",
        "name": "MissingCapability",
        "shortDescription": {
            "text": "Privileged sink called without declaring its required capability."
        },
        "defaultConfiguration": {"level": "error"},
        "helpUri": f"{INFO_URI}#static-checker",
    },
    "TAINTED_SINK": {
        "id": "TAINTED_SINK",
        "name": "TaintedDataToSink",
        "shortDescription": {
            "text": "Untrusted or tainted data may reach a privileged sink without sanitization."
        },
        "defaultConfiguration": {"level": "error"},
        "helpUri": f"{INFO_URI}/blob/main/docs/sanitizers.md",
    },
    "UNUSED_CAP": {
        "id": "UNUSED_CAP",
        "name": "UnusedCapability",
        "shortDescription": {
            "text": "Declared capability is never used by any privileged sink."
        },
        "defaultConfiguration": {"level": "warning"},
        "helpUri": f"{INFO_URI}#static-checker",
    },
}


def _to_sarif_level(severity: str) -> str:
    sev = (severity or "").lower()
    if sev == "error":
        return "error"
    if sev == "warning":
        return "warning"
    return "note"


def _normalize_uri(filepath: str) -> str:
    raw = str(filepath)
    try:
        rel = os.path.relpath(raw)
        return Path(rel).as_posix()
    except ValueError:
        # e.g. different drives on Windows
        return Path(raw).as_posix()


def _diag_fields(diag: Union[Diagnostic, Mapping[str, object]]) -> Tuple[str, str, str, int, int]:
    if isinstance(diag, Diagnostic):
        return diag.severity, diag.code, diag.message, diag.line, diag.col
    severity = str(diag.get("severity", "warning"))
    code = str(diag.get("code", "GK_DIAGNOSTIC"))
    message = str(diag.get("message", ""))
    line = int(diag.get("line", 1) or 1)
    col = int(diag.get("col", 1) or 1)
    return severity, code, message, line, col


def build_sarif_report(
    file_diagnostics: Sequence[Tuple[str, Sequence[Union[Diagnostic, Mapping[str, object]]]]],
    tool_version: Optional[str] = None,
) -> Dict[str, object]:
    """Build a SARIF 2.1.0 report dict from ``(filepath, diagnostics)`` pairs."""
    version = tool_version or __version__
    rules: List[Dict[str, object]] = list(SARIF_RULES.values())
    known_rule_ids = {r["id"] for r in rules}
    results: List[Dict[str, object]] = []

    for filepath, diagnostics in file_diagnostics:
        uri = _normalize_uri(filepath)
        for diag in diagnostics:
            severity, code, message, line, col = _diag_fields(diag)
            level = _to_sarif_level(severity)
            if code not in known_rule_ids:
                rules.append(
                    {
                        "id": code,
                        "name": code,
                        "shortDescription": {"text": code},
                        "defaultConfiguration": {"level": level},
                        "helpUri": INFO_URI,
                    }
                )
                known_rule_ids.add(code)

            results.append(
                {
                    "ruleId": code,
                    "level": level,
                    "message": {"text": message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {
                                    "startLine": max(1, int(line)),
                                    "startColumn": max(1, int(col)),
                                },
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "gk-lang",
                        "version": version,
                        "informationUri": INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
