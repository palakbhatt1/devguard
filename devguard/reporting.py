"""Machine-readable report formats for scan results (JSON, SARIF 2.1.0, GitHub annotations)."""
from __future__ import annotations

import json
from typing import Iterable, List

from devguard import __version__


def to_json(findings: Iterable, meta: dict | None = None) -> str:
    items = [f.to_dict() for f in findings]
    payload = {"tool": "devguard", "version": __version__, "count": len(items), "findings": items}
    if meta:
        payload.update(meta)
    return json.dumps(payload, indent=2)


def to_sarif(findings: Iterable) -> str:
    findings = list(findings)
    rules = {}
    results: List[dict] = []
    for f in findings:
        rid = "devguard/" + f.rule_name.lower().replace(" ", "-").replace("(", "").replace(")", "")
        rules.setdefault(rid, {"id": rid, "name": f.rule_name, "shortDescription": {"text": f"{f.rule_name} detected"}})
        results.append(
            {
                "ruleId": rid,
                "level": "error" if f.is_real_secret else "note",
                "message": {"text": f"{f.rule_name} detected: {f.masked_value}"},
                "partialFingerprints": {"devguardFingerprint/v1": f.fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line_number)},
                        }
                    }
                ],
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "DevGuard", "version": __version__, "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def to_github_annotations(findings: Iterable) -> str:
    """Workflow commands understood by GitHub Actions (show inline on the PR diff)."""
    lines = []
    for f in findings:
        level = "error" if f.is_real_secret else "notice"
        lines.append(f"::{level} file={f.file_path.replace(chr(92), '/')},line={f.line_number},title=DevGuard::{f.rule_name} {f.masked_value}")
    return "\n".join(lines)
