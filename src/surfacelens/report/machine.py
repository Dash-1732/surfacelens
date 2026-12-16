"""Machine-readable output: JSON and SARIF 2.1.0 (GitHub code scanning)."""

from __future__ import annotations

import json

from .. import __version__
from ..models import ScanResult, Severity

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub sorts code-scanning alerts with this 0-10 "security-severity" property.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def render_json(results: list[ScanResult]) -> str:
    payload = {"tool": "surfacelens", "version": __version__, "results": [r.to_dict() for r in results]}
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(results: list[ScanResult]) -> str:
    rules: dict[str, dict] = {}
    sarif_results = []
    for res in results:
        for f in res.sorted_findings():
            rules.setdefault(
                f.id,
                {
                    "id": f.id,
                    "name": f.id.replace(".", "_"),
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation or f.description},
                    "helpUri": f.references[0] if f.references else "https://github.com/Dash-1732/surfacelens",
                    "properties": {
                        "security-severity": SECURITY_SEVERITY[f.severity],
                        "tags": ["security"] + ([f"external/cwe/cwe-{f.cwe}"] if f.cwe else []),
                    },
                },
            )
            sarif_results.append(
                {
                    "ruleId": f.id,
                    "level": SARIF_LEVEL[f.severity],
                    "message": {"text": f"{f.title}. {f.evidence}".strip()},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": res.target}}}],
                }
            )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SurfaceLens",
                        "version": __version__,
                        "informationUri": "https://github.com/Dash-1732/surfacelens",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)
