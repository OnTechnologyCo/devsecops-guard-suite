#!/usr/bin/env python3
"""DevSecOps Guard Pro Suite — Unified Multi-Auditor Runner & SARIF 2.1.0 Exporter.

Zero external dependencies (Python 3.9+ stdlib only).
Auto-detects and audits:
  - AWS IAM JSON Policies (iam-policy-guard)
  - AsyncAPI 3.x JSON Specs (asyncapi3-guard)
  - Ansible Playbook YAML (ansible-playbook-guard)
  - MongoDB mongod.conf (mongod-cis-guard)
Outputs unified Console, JSON, or GitHub Code Scanning SARIF 2.1.0 reports.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple


BUNDLE_ROOT = Path(__file__).resolve().parents[1]
PRODUCTS_ROOT = Path(__file__).resolve().parents[2]

AUDITOR_SPECS = {
    "iam-policy-guard": (
        "iam_policy_guard.py",
        PRODUCTS_ROOT / "iam-policy-guard" / "cli" / "iam_policy_guard.py",
        "audit_iam_policy",
        "json",
    ),
    "asyncapi3-guard": (
        "asyncapi3_guard.py",
        PRODUCTS_ROOT / "asyncapi3-guard" / "cli" / "asyncapi3_guard.py",
        "audit_asyncapi_dict",
        "json",
    ),
    "ansible-playbook-guard": (
        "ansible_playbook_guard.py",
        PRODUCTS_ROOT / "ansible-playbook-guard" / "cli" / "ansible_playbook_guard.py",
        "audit_ansible_playbook",
        "text",
    ),
    "mongod-cis-guard": (
        "mongod_cis_guard.py",
        PRODUCTS_ROOT / "mongod-cis-guard" / "cli" / "mongod_cis_guard.py",
        "audit_mongod_conf",
        "text",
    ),
}

SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def _load_auditor(name: str) -> Tuple[Callable[[Any], Dict[str, Any]], str]:
    local_filename, fallback_path, fn_name, mode = AUDITOR_SPECS[name]
    local_path = BUNDLE_ROOT / "auditors" / local_filename
    mod_path = local_path if local_path.is_file() else fallback_path
    if not mod_path.is_file():
        raise FileNotFoundError(f"Bundled auditor not found: {mod_path}")
    mod_name = f"suite_{name.replace('-', '_')}"
    spec = importlib.util.spec_from_file_location(mod_name, str(mod_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, fn_name), mode


def detect_auditor(path: Path, text: str) -> str | None:
    name_l = path.name.lower()
    suffix_l = path.suffix.lower()

    if suffix_l == ".json":
        try:
            data = json.loads(text)
        except Exception:
            return None
        if isinstance(data, dict):
            if "asyncapi" in data:
                return "asyncapi3-guard"
            if "Statement" in data or "Version" in data:
                return "iam-policy-guard"
        return None

    if "mongod" in name_l or ("storage:" in text and "net:" in text and "bindIp" in text):
        return "mongod-cis-guard"

    if suffix_l in {".yml", ".yaml"} and ("hosts:" in text or "tasks:" in text or "ansible.builtin." in text):
        return "ansible-playbook-guard"

    return None


def scan_paths(paths: List[Path]) -> Dict[str, Any]:
    targets: List[Path] = []
    for p in paths:
        if p.is_file():
            targets.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in {".json", ".yml", ".yaml", ".conf"}:
                    targets.append(child)

    results: List[Dict[str, Any]] = []
    cache: Dict[str, Tuple[Callable[[Any], Dict[str, Any]], str]] = {}

    for fpath in targets:
        try:
            text = fpath.read_text(encoding="utf-8-sig")
        except Exception:
            continue
        auditor_name = detect_auditor(fpath, text)
        if not auditor_name:
            continue
        if auditor_name not in cache:
            cache[auditor_name] = _load_auditor(auditor_name)
        fn, mode = cache[auditor_name]
        report = fn(json.loads(text) if mode == "json" else text)
        report["auditor"] = auditor_name
        report["file"] = str(fpath)
        results.append(report)

    avg_score = round(sum(r["score"] for r in results) / len(results), 1) if results else 100.0
    total_findings = sum(r["findingCount"] for r in results)
    min_score_seen = min((r["score"] for r in results), default=100)

    return {
        "suite": "DevSecOps Guard Pro Suite",
        "version": "1.0.0",
        "filesScanned": len(results),
        "averageScore": avg_score,
        "minScoreSeen": min_score_seen,
        "totalFindings": total_findings,
        "results": results,
    }


def to_sarif(suite_report: Dict[str, Any]) -> Dict[str, Any]:
    rules_map: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    for r in suite_report["results"]:
        file_uri = Path(r["file"]).as_posix()
        for f in r["findings"]:
            rid = f["rule_id"]
            if rid not in rules_map:
                rules_map[rid] = {
                    "id": rid,
                    "name": f["category"].replace(" ", ""),
                    "shortDescription": {"text": f["category"]},
                    "help": {"text": f["remediation"]},
                    "defaultConfiguration": {"level": SARIF_LEVEL.get(f["severity"], "warning")},
                }
            sarif_results.append(
                {
                    "ruleId": rid,
                    "level": SARIF_LEVEL.get(f["severity"], "warning"),
                    "message": {"text": f"{f['message']} Fix: {f['remediation']}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": file_uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DevSecOps Guard Pro Suite",
                        "version": suite_report["version"],
                        "informationUri": "https://github.com/OnTechnologyCo",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="DevSecOps Guard Pro Suite — Unified Multi-Auditor CLI & SARIF 2.1.0 Exporter"
    )
    parser.add_argument("targets", nargs="+", help="Files or directories to scan")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print unified JSON report")
    parser.add_argument("--sarif", help="Write SARIF 2.1.0 report to specified file path")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum required score per file (default: 85)")
    args = parser.parse_args(argv)

    suite_report = scan_paths([Path(t) for t in args.targets])

    if args.sarif:
        sarif_doc = to_sarif(suite_report)
        Path(args.sarif).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    if args.as_json:
        print(json.dumps(suite_report, indent=2))
    else:
        print(
            f"DevSecOps Guard Pro Suite v{suite_report['version']} — "
            f"Files: {suite_report['filesScanned']} | Avg Score: {suite_report['averageScore']}/100 | "
            f"Total Findings: {suite_report['totalFindings']}"
        )
        for r in suite_report["results"]:
            print(
                f"  [{r['grade']}] {Path(r['file']).name} ({r['auditor']}) -> "
                f"{r['score']}/100 ({r['findingCount']} finding(s))"
            )

    return 0 if suite_report["minScoreSeen"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
