# DevSecOps Guard Pro — Zero-Dependency Multi-Auditor CLI + SARIF 2.1.0 CI/CD Pack

Thank you for purchasing **DevSecOps Guard Pro** by OnTechnologyCo!
This bundle runs 100% locally with **Python 3.9+ stdlib only** (zero `pip install`, zero external network calls, air-gapped ready).

## Included Files
- `bin/devsecops_suite.py` — Unified multi-domain scanner & **SARIF 2.1.0** exporter
- `auditors/` — 4 standalone zero-dependency auditors (32 production rules total):
  - `iam_policy_guard.py` (AWS IAM JSON Least-Privilege & Privilege Escalation — `IAM-001`~`IAM-008`)
  - `asyncapi3_guard.py` (AsyncAPI 3.x Event-Driven Architecture Security — `EDA-001`~`EDA-008`)
  - `ansible_playbook_guard.py` (Ansible Playbook YAML Hardening — `ANS-001`~`ANS-008`)
  - `mongod_cis_guard.py` (MongoDB `mongod.conf` CIS Benchmark — `MDB-001`~`MDB-008`)
- `ci/github-actions-devsecops-gate.yml` — Drop-in GitHub Actions workflow with `github/codeql-action/upload-sarif@v3`

## Quick Start

```bash
# Scan an entire repository and fail CI if any file scores below 85
python bin/devsecops_suite.py . --min-score 85

# Export GitHub Code Scanning SARIF 2.1.0 report
python bin/devsecops_suite.py . --sarif devsecops-results.sarif --min-score 85

# Export unified JSON report
python bin/devsecops_suite.py path/to/policy.json path/to/playbook.yml --json
```

## License
Commercial Team License — see `LICENSE_COMMERCIAL.txt`.
