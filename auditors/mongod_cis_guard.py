#!/usr/bin/env python3
"""MongoD CIS Guard — Zero-Dependency MongoDB mongod.conf Security & CIS Benchmark Auditor."""

from __future__ import annotations

import argparse
import json
import re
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

AUTH_ENABLED_RE = re.compile(r"^\s*authorization\s*:\s*['\"]?enabled['\"]?\b", re.IGNORECASE)
BIND_IP_ALL_RE = re.compile(r"^\s*bindIpAll\s*:\s*true\b", re.IGNORECASE)
BIND_IP_WILDCARD_RE = re.compile(r"^\s*bindIp\s*:\s*.*(0\.0\.0\.0|::)(?!\d)", re.IGNORECASE)
TLS_REQUIRE_RE = re.compile(r"^\s*mode\s*:\s*['\"]?requireTLS['\"]?\b", re.IGNORECASE)
ALLOW_INVALID_CERT_RE = re.compile(
    r"^\s*(allowInvalidCertificates|allowInvalidHostnames)\s*:\s*true\b", re.IGNORECASE
)
DISABLED_PROTO_RE = re.compile(r"^\s*disabledProtocols\s*:\s*(.+)$", re.IGNORECASE)
JS_DISABLED_RE = re.compile(r"^\s*javascriptEnabled\s*:\s*false\b", re.IGNORECASE)
PORT_RE = re.compile(r"^\s*port\s*:\s*(\d+)\b", re.IGNORECASE)
LOG_APPEND_TRUE_RE = re.compile(r"^\s*logAppend\s*:\s*true\b", re.IGNORECASE)
AUDIT_OR_REDACT_RE = re.compile(
    r"^\s*(auditLog\s*:|redactClientLogData\s*:\s*true\b)", re.IGNORECASE
)
UNSAFE_AUTH_TRANSITION_RE = re.compile(
    r"^\s*(transitionToAuth|enableLocalhostAuthBypass)\s*:\s*true\b", re.IGNORECASE
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def audit_mongod_conf(text: str) -> Dict[str, Any]:
    lines = text.splitlines()
    findings: List[Finding] = []

    auth_enabled = False
    wildcard_bind_lines: List[int] = []
    tls_required = False
    invalid_cert_lines: List[int] = []
    disabled_protos_text = ""
    js_disabled = False
    port_val: int | None = None
    log_append_true = False
    audit_or_redact = False
    unsafe_transition_lines: List[int] = []

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code_line = _strip_comment(raw_line)

        if AUTH_ENABLED_RE.search(code_line):
            auth_enabled = True

        if BIND_IP_ALL_RE.search(code_line) or BIND_IP_WILDCARD_RE.search(code_line):
            wildcard_bind_lines.append(lineno)

        if TLS_REQUIRE_RE.search(code_line):
            tls_required = True

        if ALLOW_INVALID_CERT_RE.search(code_line):
            invalid_cert_lines.append(lineno)

        m_dp = DISABLED_PROTO_RE.search(code_line)
        if m_dp:
            disabled_protos_text += " " + m_dp.group(1)

        if JS_DISABLED_RE.search(code_line):
            js_disabled = True

        m_port = PORT_RE.search(code_line)
        if m_port:
            port_val = int(m_port.group(1))

        if LOG_APPEND_TRUE_RE.search(code_line):
            log_append_true = True

        if AUDIT_OR_REDACT_RE.search(code_line):
            audit_or_redact = True

        if UNSAFE_AUTH_TRANSITION_RE.search(code_line):
            unsafe_transition_lines.append(lineno)

    # MDB-001: RBAC Authorization
    if not auth_enabled:
        findings.append(
            Finding(
                rule_id="MDB-001",
                severity="CRITICAL",
                category="Access Control (RBAC)",
                message="'security.authorization: enabled' is missing or disabled.",
                remediation="Set 'security:\\n  authorization: enabled' to enforce role-based access control on all connections.",
            )
        )

    # MDB-002: Network Binding Exposure
    if wildcard_bind_lines:
        findings.append(
            Finding(
                rule_id="MDB-002",
                severity="CRITICAL",
                category="Network Interface Exposure",
                message=f"Wildcard binding ('0.0.0.0', '::', or 'bindIpAll: true') on line(s): {', '.join(map(str, wildcard_bind_lines[:5]))}.",
                remediation="Restrict 'net.bindIp' to '127.0.0.1' and explicit private VPC/LAN IP addresses.",
            )
        )

    # MDB-003: Mandatory TLS Enforcement
    if not tls_required:
        findings.append(
            Finding(
                rule_id="MDB-003",
                severity="CRITICAL",
                category="Transport Encryption (TLS)",
                message="'net.tls.mode: requireTLS' is not configured.",
                remediation="Enforce 'net.tls.mode: requireTLS' with valid 'certificateKeyFile' and 'CAFile'.",
            )
        )

    # MDB-004: TLS Verification & Legacy Protocol Hardening
    dp_upper = disabled_protos_text.upper()
    legacy_not_disabled = not ("TLS1_0" in dp_upper and "TLS1_1" in dp_upper)
    if invalid_cert_lines or legacy_not_disabled:
        reasons: List[str] = []
        if invalid_cert_lines:
            reasons.append(f"invalid certificate/hostname bypass on line(s) {', '.join(map(str, invalid_cert_lines[:4]))}")
        if legacy_not_disabled:
            reasons.append("'net.tls.disabledProtocols' does not disable both TLS1_0 and TLS1_1")
        findings.append(
            Finding(
                rule_id="MDB-004",
                severity="HIGH",
                category="TLS Protocol & Cert Hygiene",
                message=f"Weak TLS configuration: {'; '.join(reasons)}.",
                remediation="Remove 'allowInvalidCertificates/Hostnames: true' and set 'disabledProtocols: TLS1_0,TLS1_1'.",
            )
        )

    # MDB-005: Server-Side JavaScript
    if not js_disabled:
        findings.append(
            Finding(
                rule_id="MDB-005",
                severity="HIGH",
                category="Server-Side JS Attack Surface",
                message="'security.javascriptEnabled: false' is not set (enables $where/MapReduce JS execution).",
                remediation="Set 'security:\\n  javascriptEnabled: false' unless server-side JS is strictly required.",
            )
        )

    # MDB-006: Default Port 27017
    if port_val is None or port_val == 27017:
        findings.append(
            Finding(
                rule_id="MDB-006",
                severity="MEDIUM",
                category="Default Port Exposure",
                message=f"MongoDB uses default port ({port_val if port_val is not None else '27017 omitted'}).",
                remediation="Configure a non-default 'net.port' (e.g., 27018–27999) alongside firewall allowlists.",
            )
        )

    # MDB-007: Audit Logging & Log Persistence
    if not log_append_true or not audit_or_redact:
        missing_log: List[str] = []
        if not log_append_true:
            missing_log.append("'systemLog.logAppend: true'")
        if not audit_or_redact:
            missing_log.append("'auditLog' or 'security.redactClientLogData: true'")
        findings.append(
            Finding(
                rule_id="MDB-007",
                severity="MEDIUM",
                category="Audit & Log Integrity",
                message=f"Missing log/audit hardening: {', '.join(missing_log)}.",
                remediation="Enable 'systemLog.logAppend: true' and configure 'auditLog' and/or 'security.redactClientLogData: true'.",
            )
        )

    # MDB-008: Auth Transition / Localhost Bypass Left Enabled
    if unsafe_transition_lines:
        findings.append(
            Finding(
                rule_id="MDB-008",
                severity="MEDIUM",
                category="Auth Bypass Flags",
                message=f"'transitionToAuth' or 'enableLocalhostAuthBypass' enabled on line(s): {', '.join(map(str, unsafe_transition_lines[:4]))}.",
                remediation="Disable 'transitionToAuth' and 'enableLocalhostAuthBypass' immediately after initial cluster bootstrap.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "CIS_HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "AT_RISK"

    return {
        "lineCount": len(lines),
        "port": port_val if port_val is not None else 27017,
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="MongoD CIS Guard — Zero-Dependency MongoDB mongod.conf Security & CIS Benchmark Auditor"
    )
    parser.add_argument("conf_file", help="Path to mongod.conf YAML file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.conf_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    text = path.read_text(encoding="utf-8-sig")
    report = audit_mongod_conf(text)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"MongoD CIS Guard — {path.name}")
        print(
            f"Lines: {report['lineCount']} | Port: {report['port']} | "
            f"Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}"
        )
        if not report["findings"]:
            print("PASS: mongod.conf satisfies all 8 MongoDB CIS security checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
