#!/usr/bin/env python3
"""Ansible Playbook Guard — Zero-Dependency Ansible YAML Security & Safety Auditor."""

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

VALIDATE_CERTS_FALSE_RE = re.compile(r"^\s*validate_certs\s*:\s*(false|no)\b", re.IGNORECASE)
SECRET_KEY_RE = re.compile(
    r"^\s*(?:-\s*)?(password|passwd|secret|api_?key|token|private_?key|client_secret)\s*:\s*(.+)$",
    re.IGNORECASE,
)
NO_LOG_TRUE_RE = re.compile(r"^\s*no_log\s*:\s*(true|yes)\b", re.IGNORECASE)
REMOTE_PIPE_RE = re.compile(r"(curl|wget)\s+[^#\n]*\|\s*(ba)?sh\b", re.IGNORECASE)
WORLD_WRITABLE_MODE_RE = re.compile(r"^\s*mode\s*:\s*['\"]?0?(777|666)['\"]?\b")
UNQUOTED_OCTAL_MODE_RE = re.compile(r"^\s*mode\s*:\s*0[0-7]{3}\s*(#.*)?$")
HOSTS_ALL_RE = re.compile(r"^\s*(?:-\s*)?hosts\s*:\s*all\b", re.IGNORECASE)
BECOME_TRUE_RE = re.compile(r"^\s*become\s*:\s*(true|yes)\b", re.IGNORECASE)
STRICT_HOST_KEY_NO_RE = re.compile(r"StrictHostKeyChecking\s*=\s*no", re.IGNORECASE)
UNPINNED_STATE_RE = re.compile(r"^\s*state\s*:\s*latest\b", re.IGNORECASE)
UNPINNED_GIT_RE = re.compile(r"^\s*version\s*:\s*['\"]?(main|master|HEAD)['\"]?\s*(#.*)?$", re.IGNORECASE)
IGNORE_ERRORS_TRUE_RE = re.compile(r"^\s*ignore_errors\s*:\s*(true|yes)\b", re.IGNORECASE)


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


def audit_ansible_playbook(text: str) -> Dict[str, Any]:
    lines = text.splitlines()
    findings: List[Finding] = []

    validate_certs_lines: List[int] = []
    plaintext_secret_lines: List[int] = []
    secret_ref_seen = False
    no_log_seen = False
    remote_pipe_lines: List[int] = []
    world_writable_lines: List[int] = []
    unquoted_octal_lines: List[int] = []
    hosts_all_seen = False
    become_true_seen = False
    strict_host_key_no_lines: List[int] = []
    unpinned_lines: List[int] = []
    ignore_errors_lines: List[int] = []

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code_line = _strip_comment(raw_line)

        if VALIDATE_CERTS_FALSE_RE.search(code_line):
            validate_certs_lines.append(lineno)

        if NO_LOG_TRUE_RE.search(code_line):
            no_log_seen = True

        m_sec = SECRET_KEY_RE.search(code_line)
        if m_sec:
            secret_ref_seen = True
            val = m_sec.group(2).strip().strip("'\"")
            is_templated = ("{{" in val and "}}" in val) or val.startswith("!vault")
            if val and not is_templated:
                plaintext_secret_lines.append(lineno)

        if REMOTE_PIPE_RE.search(code_line):
            remote_pipe_lines.append(lineno)

        if WORLD_WRITABLE_MODE_RE.search(code_line):
            world_writable_lines.append(lineno)

        if UNQUOTED_OCTAL_MODE_RE.search(raw_line):
            unquoted_octal_lines.append(lineno)

        if HOSTS_ALL_RE.search(code_line):
            hosts_all_seen = True
        if BECOME_TRUE_RE.search(code_line):
            become_true_seen = True
        if STRICT_HOST_KEY_NO_RE.search(code_line):
            strict_host_key_no_lines.append(lineno)

        if UNPINNED_STATE_RE.search(code_line) or UNPINNED_GIT_RE.search(code_line):
            unpinned_lines.append(lineno)

        if IGNORE_ERRORS_TRUE_RE.search(code_line):
            ignore_errors_lines.append(lineno)

    # ANS-001: TLS Certificate Validation Bypass
    if validate_certs_lines:
        findings.append(
            Finding(
                rule_id="ANS-001",
                severity="CRITICAL",
                category="TLS Verification Bypass",
                message=f"'validate_certs: false/no' disables TLS verification on line(s): {', '.join(map(str, validate_certs_lines[:5]))}.",
                remediation="Set 'validate_certs: true' and add internal CAs to the host trust store instead.",
            )
        )

    # ANS-002: Hardcoded Secrets or Missing no_log
    if plaintext_secret_lines or (secret_ref_seen and not no_log_seen):
        parts: List[str] = []
        if plaintext_secret_lines:
            parts.append(f"hardcoded literal secret(s) on line(s) {', '.join(map(str, plaintext_secret_lines[:5]))}")
        if secret_ref_seen and not no_log_seen:
            parts.append("sensitive task(s) missing 'no_log: true'")
        findings.append(
            Finding(
                rule_id="ANS-002",
                severity="CRITICAL",
                category="Secret Exposure & no_log",
                message=f"Credential hygiene violation: {'; '.join(parts)}.",
                remediation="Move secrets to Ansible Vault ('{{ vault_* }}') and set 'no_log: true' on sensitive tasks.",
            )
        )

    # ANS-003: Remote Shell Pipe
    if remote_pipe_lines:
        findings.append(
            Finding(
                rule_id="ANS-003",
                severity="HIGH",
                category="Remote Pipe Execution",
                message=f"Unsafe 'curl/wget | sh' shell pipe detected on line(s): {', '.join(map(str, remote_pipe_lines[:5]))}.",
                remediation="Download artifacts with 'ansible.builtin.get_url' + 'checksum' verification instead of piping to sh.",
            )
        )

    # ANS-004: World-Writable File Mode
    if world_writable_lines:
        findings.append(
            Finding(
                rule_id="ANS-004",
                severity="HIGH",
                category="World-Writable Permissions",
                message=f"World-writable file mode (0777/0666) on line(s): {', '.join(map(str, world_writable_lines[:5]))}.",
                remediation="Use least-privilege quoted modes such as '0640', '0600', or '0755'.",
            )
        )

    # ANS-005: Broad Privilege Escalation / Host Key Bypass
    if (hosts_all_seen and become_true_seen) or strict_host_key_no_lines:
        reasons: List[str] = []
        if hosts_all_seen and become_true_seen:
            reasons.append("'hosts: all' paired with play-wide 'become: true'")
        if strict_host_key_no_lines:
            reasons.append(f"'StrictHostKeyChecking=no' on line(s) {', '.join(map(str, strict_host_key_no_lines[:4]))}")
        findings.append(
            Finding(
                rule_id="ANS-005",
                severity="HIGH",
                category="Privilege & SSH Scope",
                message=f"Overly broad host/privilege scope: {'; '.join(reasons)}.",
                remediation="Target specific inventory groups, scope 'become: true' to individual tasks, and keep SSH host key checking enabled.",
            )
        )

    # ANS-006: Unpinned Package / Git Version
    if unpinned_lines:
        findings.append(
            Finding(
                rule_id="ANS-006",
                severity="MEDIUM",
                category="Supply-Chain Pinning",
                message=f"Unpinned 'state: latest' or floating git branch on line(s): {', '.join(map(str, unpinned_lines[:5]))}.",
                remediation="Pin explicit package versions with 'state: present' and pin git repos to immutable tags or commit SHAs.",
            )
        )

    # ANS-007: Silent Failure Suppression
    if ignore_errors_lines:
        findings.append(
            Finding(
                rule_id="ANS-007",
                severity="MEDIUM",
                category="Silent Error Suppression",
                message=f"'ignore_errors: true/yes' suppresses failures on line(s): {', '.join(map(str, ignore_errors_lines[:5]))}.",
                remediation="Use explicit 'failed_when' conditions or 'block/rescue' handlers instead of 'ignore_errors: true'.",
            )
        )

    # ANS-008: Unquoted Octal Mode
    if unquoted_octal_lines:
        findings.append(
            Finding(
                rule_id="ANS-008",
                severity="MEDIUM",
                category="YAML Octal Mode Footgun",
                message=f"Unquoted octal file mode on line(s): {', '.join(map(str, unquoted_octal_lines[:5]))}.",
                remediation="Quote all numeric file modes as strings (e.g., mode: '0644') to avoid YAML octal conversion bugs.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "ANSIBLE_HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "AT_RISK"

    return {
        "lineCount": len(lines),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ansible Playbook Guard — Zero-Dependency Ansible YAML Security & Safety Auditor"
    )
    parser.add_argument("playbook_file", help="Path to Ansible Playbook YAML file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.playbook_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    text = path.read_text(encoding="utf-8-sig")
    report = audit_ansible_playbook(text)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Ansible Playbook Guard — {path.name}")
        print(
            f"Lines: {report['lineCount']} | Score: {report['score']}/100 ({report['grade']}) | "
            f"Findings: {report['findingCount']}"
        )
        if not report["findings"]:
            print("PASS: Ansible playbook satisfies all 8 security & safety checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
