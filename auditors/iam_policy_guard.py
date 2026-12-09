#!/usr/bin/env python3
"""IAM Policy Guard — Zero-Dependency AWS IAM JSON Least-Privilege & Privilege Escalation Auditor."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

PRIV_ESC_ACTIONS = {
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
}

SENSITIVE_DATA_ACTIONS = {
    "s3:getobject",
    "s3:putobject",
    "kms:decrypt",
    "secretsmanager:getsecretvalue",
    "sts:assumerole",
}

HIGH_RISK_SERVICE_WILDCARDS = {
    "*",
    "*:*",
    "iam:*",
    "sts:*",
    "kms:*",
    "s3:*",
    "ec2:*",
    "lambda:*",
    "organizations:*",
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def _as_list(val: Any) -> List[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _has_wildcard_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for v in principal.values():
            for item in _as_list(v):
                if str(item).strip() == "*":
                    return True
    return False


def audit_iam_policy(doc: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Finding] = []

    # IAM-001: Policy Version Standard
    ver = str(doc.get("Version") or "").strip()
    if ver != "2012-10-17":
        findings.append(
            Finding(
                rule_id="IAM-001",
                severity="MEDIUM",
                category="Policy Version Standard",
                message=f"Policy Version is '{ver or 'missing'}' (expected '2012-10-17').",
                remediation="Set top-level \"Version\": \"2012-10-17\" to enable modern IAM policy variables and semantics.",
            )
        )

    raw_stmts = _as_list(doc.get("Statement"))
    stmts = [s for s in raw_stmts if isinstance(s, dict)]

    wildcard_actions: List[str] = []
    wildcard_resources: int = 0
    priv_esc_hits: List[str] = []
    public_principals: int = 0
    not_bypass_hits: List[str] = []
    missing_sid_count: int = 0
    unconditioned_sensitive: List[str] = []

    for idx, stmt in enumerate(stmts):
        sid = str(stmt.get("Sid") or "").strip()
        if not sid:
            missing_sid_count += 1

        effect = str(stmt.get("Effect") or "").strip().lower()
        if effect != "allow":
            continue

        actions = [str(a).strip() for a in _as_list(stmt.get("Action")) if str(a).strip()]
        actions_lower = [a.lower() for a in actions]
        resources = [str(r).strip() for r in _as_list(stmt.get("Resource")) if str(r).strip()]
        condition = stmt.get("Condition")
        has_condition = isinstance(condition, dict) and len(condition) > 0

        # IAM-002: Wildcard Action / Full Service Admin
        for act, act_l in zip(actions, actions_lower):
            if act_l in HIGH_RISK_SERVICE_WILDCARDS or act_l.endswith(":*"):
                wildcard_actions.append(act)

        # IAM-003: Wildcard Resource without Condition
        if any(r == "*" for r in resources) and not has_condition:
            wildcard_resources += 1

        # IAM-004: Privilege Escalation Vectors
        for act, act_l in zip(actions, actions_lower):
            if act_l in PRIV_ESC_ACTIONS:
                if any(r == "*" for r in resources) or not has_condition:
                    priv_esc_hits.append(act)

        # IAM-005: Public / Wildcard Principal without Condition
        if _has_wildcard_principal(stmt.get("Principal")) and not has_condition:
            public_principals += 1

        # IAM-006: Allow + NotAction / NotResource bypass
        if stmt.get("NotAction") is not None:
            not_bypass_hits.append(f"Statement[{idx}].NotAction")
        if stmt.get("NotResource") is not None:
            not_bypass_hits.append(f"Statement[{idx}].NotResource")

        # IAM-008: Sensitive data/security actions without Condition guardrails
        if not has_condition:
            for act, act_l in zip(actions, actions_lower):
                if act_l in SENSITIVE_DATA_ACTIONS:
                    unconditioned_sensitive.append(act)

    if wildcard_actions:
        findings.append(
            Finding(
                rule_id="IAM-002",
                severity="CRITICAL",
                category="Wildcard Action Admin",
                message=f"Allow statement(s) grant overly broad wildcard action(s): {', '.join(sorted(set(wildcard_actions))[:5])}.",
                remediation="Replace '*' and 'service:*' with explicit least-privilege API actions.",
            )
        )

    if wildcard_resources > 0:
        findings.append(
            Finding(
                rule_id="IAM-003",
                severity="HIGH",
                category="Wildcard Resource Scope",
                message=f"{wildcard_resources} Allow statement(s) use 'Resource': '*' without restricting Condition keys.",
                remediation="Scope Resource to specific ARNs (account/region/prefix) or enforce strict Condition guardrails.",
            )
        )

    if priv_esc_hits:
        findings.append(
            Finding(
                rule_id="IAM-004",
                severity="CRITICAL",
                category="Privilege Escalation Vector",
                message=f"Unconstrained privilege escalation action(s) allowed: {', '.join(sorted(set(priv_esc_hits))[:5])}.",
                remediation="Restrict iam:PassRole and IAM mutation actions to specific role ARNs and Condition keys (e.g., iam:PassedToService, permissions boundaries).",
            )
        )

    if public_principals > 0:
        findings.append(
            Finding(
                rule_id="IAM-005",
                severity="CRITICAL",
                category="Public Wildcard Principal",
                message=f"{public_principals} Allow statement(s) grant Principal '*' without a restricting Condition.",
                remediation="Specify exact AWS account/role ARNs or add aws:PrincipalOrgID / aws:SourceArn Condition constraints.",
            )
        )

    if not_bypass_hits:
        findings.append(
            Finding(
                rule_id="IAM-006",
                severity="HIGH",
                category="NotAction/NotResource Bypass",
                message=f"Effect 'Allow' combined with inverted matcher(s): {', '.join(not_bypass_hits[:4])}.",
                remediation="Avoid Allow+NotAction/NotResource; use explicit Allow lists paired with Deny guardrails instead.",
            )
        )

    if stmts and missing_sid_count > 0:
        findings.append(
            Finding(
                rule_id="IAM-007",
                severity="MEDIUM",
                category="Statement Traceability",
                message=f"{missing_sid_count} statement(s) lack a descriptive 'Sid' identifier.",
                remediation="Add unique alphanumeric 'Sid' names (e.g., 'ReadAppConfigBucket') to every statement.",
            )
        )

    if unconditioned_sensitive:
        findings.append(
            Finding(
                rule_id="IAM-008",
                severity="MEDIUM",
                category="Missing Condition Guardrails",
                message=f"Sensitive action(s) allowed without Condition guardrails: {', '.join(sorted(set(unconditioned_sensitive))[:5])}.",
                remediation="Add Condition keys such as aws:SecureTransport, aws:PrincipalOrgID, aws:MultiFactorAuthPresent, or kms:ViaService.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "LEAST_PRIVILEGE"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "OVER_PRIVILEGED"

    return {
        "version": ver or "unknown",
        "statementCount": len(stmts),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="IAM Policy Guard — AWS IAM JSON Least-Privilege & Privilege Escalation Auditor"
    )
    parser.add_argument("policy_file", help="Path to AWS IAM Policy JSON file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.policy_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    report = audit_iam_policy(doc)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"IAM Policy Guard — {path.name}")
        print(
            f"Version: {report['version']} | Statements: {report['statementCount']} | "
            f"Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}"
        )
        if not report["findings"]:
            print("PASS: IAM policy satisfies all 8 least-privilege & privilege-escalation checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
