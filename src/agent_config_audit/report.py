"""Text, JSON and SARIF reporters."""

from __future__ import annotations

import json

from .rules import RULES
from .scanner import Finding


def to_text(findings: list[Finding]) -> str:
    if not findings:
        return "No findings. Agent/MCP configuration looks clean."
    lines = []
    for f in findings:
        lines.append(f"{f.path}:{f.line}  [{f.severity.upper()}] {f.rule_id} {f.title}")
        lines.append(f"    evidence: {f.evidence}")
        lines.append(f"    fix: {f.remediation}")
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(f"{n} {sev}" for sev, n in sorted(counts.items()))
    lines.append(f"\n{len(findings)} finding(s): {summary}")
    return "\n".join(lines)


def to_json(findings: list[Finding]) -> str:
    return json.dumps({"findings": [f.to_dict() for f in findings]}, indent=2)


def to_sarif(findings: list[Finding]) -> str:
    """SARIF 2.1.0, for GitHub code scanning upload."""
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}
    rules = [
        {"id": rule_id, "name": rule_id,
         "shortDescription": {"text": title},
         "fullDescription": {"text": remediation},
         "defaultConfiguration": {"level": level[severity]}}
        for rule_id, (severity, title, remediation) in sorted(RULES.items())
    ]
    results = [
        {"ruleId": f.rule_id, "level": level[f.severity],
         "message": {"text": f"{f.title}. {f.remediation}"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": f.path},
             "region": {"startLine": max(f.line, 1)}}}]}
        for f in findings
    ]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "agent-config-audit",
                                       "informationUri": "https://github.com/Ifamtsm132/agent-config-audit",
                                       "rules": rules}},
                  "results": results}],
    }, indent=2)
