#!/usr/bin/env python3
"""AsyncAPI 3.x Guard — Zero-Dependency Event-Driven Architecture Security & Governance Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

INSECURE_PROTOCOLS = {"ws", "mqtt", "amqp", "kafka", "http", "stomp", "redis"}
SENSITIVE_PROP_RE = re.compile(
    r"(password|passwd|secret|ssn|credit_?card|api_?key|private_?key|access_?token)",
    re.IGNORECASE,
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def _collect_messages(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    msgs: List[Dict[str, Any]] = []
    channels = doc.get("channels")
    if isinstance(channels, dict):
        for ch in channels.values():
            if isinstance(ch, dict) and isinstance(ch.get("messages"), dict):
                for m in ch["messages"].values():
                    if isinstance(m, dict):
                        msgs.append(m)
    comp = doc.get("components")
    if isinstance(comp, dict) and isinstance(comp.get("messages"), dict):
        for m in comp["messages"].values():
            if isinstance(m, dict):
                msgs.append(m)
    return msgs


def audit_asyncapi_dict(doc: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Finding] = []

    # EDA-001: AsyncAPI 3.x version
    ver = str(doc.get("asyncapi") or "").strip()
    if not ver.startswith("3."):
        findings.append(
            Finding(
                rule_id="EDA-001",
                severity="HIGH",
                category="AsyncAPI 3.x Standard",
                message=f"AsyncAPI version is '{ver or 'missing'}' (expected 3.0.0 or 3.1.0).",
                remediation="Upgrade document to 'asyncapi': '3.0.0' (or '3.1.0') with decoupled channels and operations.",
            )
        )

    # EDA-002, EDA-003, EDA-008: Servers transport, security, host hygiene
    servers = doc.get("servers") if isinstance(doc.get("servers"), dict) else {}
    insecure_servers: List[str] = []
    unauth_servers: List[str] = []
    bad_hosts: List[str] = []

    for sname, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        proto = str(srv.get("protocol") or "").strip().lower()
        if proto in INSECURE_PROTOCOLS:
            insecure_servers.append(f"{sname} ({proto})")
        sec = srv.get("security")
        if not isinstance(sec, list) or len(sec) == 0:
            unauth_servers.append(sname)
        host = str(srv.get("host") or "").strip()
        if "@" in host or re.search(r"\b(localhost|127\.0\.0\.1|0\.0\.0\.0)\b", host, re.IGNORECASE):
            bad_hosts.append(f"{sname} ({host})")

    if insecure_servers:
        findings.append(
            Finding(
                rule_id="EDA-002",
                severity="CRITICAL",
                category="Broker Transport TLS",
                message=f"Unencrypted broker protocol(s) in servers: {', '.join(insecure_servers[:4])}.",
                remediation="Use TLS-encrypted protocols (wss, mqtts, amqps, kafka-secure, https).",
            )
        )

    if servers and unauth_servers:
        findings.append(
            Finding(
                rule_id="EDA-003",
                severity="CRITICAL",
                category="Broker Authentication",
                message=f"Server(s) lack 'security' scheme declarations: {', '.join(unauth_servers[:4])}.",
                remediation="Reference SASL/OAuth2/X.509 security schemes in servers.<name>.security.",
            )
        )

    # EDA-004: Info governance metadata
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    missing_info = [k for k in ("version", "contact", "license") if not info.get(k)]
    if missing_info:
        findings.append(
            Finding(
                rule_id="EDA-004",
                severity="MEDIUM",
                category="Catalog Governance",
                message=f"Missing info governance field(s): {', '.join(missing_info)}.",
                remediation="Populate info.version, info.contact, and info.license for event catalog ownership.",
            )
        )

    # EDA-005: Channels & operations
    channels = doc.get("channels") if isinstance(doc.get("channels"), dict) else {}
    operations = doc.get("operations") if isinstance(doc.get("operations"), dict) else {}
    if not channels or not operations:
        findings.append(
            Finding(
                rule_id="EDA-005",
                severity="HIGH",
                category="AsyncAPI 3.x Contract",
                message="Document is missing 'channels' or decoupled 'operations' (send/receive) definitions.",
                remediation="Define both 'channels' and 'operations' referencing channels via '$ref'.",
            )
        )

    # EDA-006 & EDA-007: Messages correlationId & PII/secret governance
    messages = _collect_messages(doc)
    missing_corr = 0
    unmarked_pii: List[str] = []

    for msg in messages:
        if "$ref" in msg:
            continue
        if not msg.get("correlationId"):
            missing_corr += 1
        payload = msg.get("payload")
        if isinstance(payload, dict) and isinstance(payload.get("properties"), dict):
            for prop_name, prop_schema in payload["properties"].items():
                if SENSITIVE_PROP_RE.search(str(prop_name)):
                    if not (isinstance(prop_schema, dict) and (prop_schema.get("x-pii") or prop_schema.get("x-encrypted"))):
                        unmarked_pii.append(str(prop_name))

    if messages and missing_corr > 0:
        findings.append(
            Finding(
                rule_id="EDA-006",
                severity="HIGH",
                category="Distributed Traceability",
                message=f"{missing_corr} message definition(s) lack a 'correlationId' location for tracing/idempotency.",
                remediation="Add 'correlationId': {'location': '$message.header#/traceparent'} to all event messages.",
            )
        )

    if unmarked_pii:
        findings.append(
            Finding(
                rule_id="EDA-007",
                severity="CRITICAL",
                category="Event Payload PII",
                message=f"Sensitive payload field(s) lack x-pii/x-encrypted governance metadata: {', '.join(sorted(set(unmarked_pii))[:5])}.",
                remediation="Remove secrets from event payloads or mark regulated fields with 'x-pii': true / 'x-encrypted': true.",
            )
        )

    if bad_hosts:
        findings.append(
            Finding(
                rule_id="EDA-008",
                severity="MEDIUM",
                category="Server Host Hygiene",
                message=f"Server host contains localhost or embedded credentials: {', '.join(bad_hosts[:4])}.",
                remediation="Use production FQDN hosts without embedded credentials.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "EDA_HARDENED"
    elif score >= 50:
        grade = "NEEDS_FIXES"
    else:
        grade = "AT_RISK"

    return {
        "asyncapi": ver or "unknown",
        "channelCount": len(channels),
        "operationCount": len(operations),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="AsyncAPI 3.x Guard — Event-Driven Architecture Security & Governance Auditor"
    )
    parser.add_argument("spec_file", help="Path to AsyncAPI JSON file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.spec_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    report = audit_asyncapi_dict(doc)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"AsyncAPI 3.x Guard — {path.name}")
        print(f"Version: {report['asyncapi']} | Channels: {report['channelCount']} | Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: AsyncAPI 3.x contract satisfies all 8 EDA security & governance checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
