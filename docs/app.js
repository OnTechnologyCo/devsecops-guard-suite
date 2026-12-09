(() => {
  "use strict";

  const PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };

  const IAM_VULN = JSON.stringify(
    {
      Version: "2008-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: "*",
          Action: ["s3:*", "iam:PassRole", "secretsmanager:GetSecretValue"],
          Resource: "*",
        },
      ],
    },
    null,
    2
  );

  const IAM_HARDENED = JSON.stringify(
    {
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "ReadScopedArtifactsOverTLS",
          Effect: "Allow",
          Action: ["s3:GetObject"],
          Resource: "arn:aws:s3:::acme-prod-artifacts/releases/*",
          Condition: {
            Bool: { "aws:SecureTransport": "true" },
            StringEquals: { "aws:PrincipalOrgID": "o-example12345" },
          },
        },
      ],
    },
    null,
    2
  );

  const ANSIBLE_VULN = `---
- name: Legacy deploy
  hosts: all
  become: true
  tasks:
    - name: Install latest
      ansible.builtin.apt:
        name: nginx
        state: latest
      ignore_errors: true
    - name: Unverified download
      ansible.builtin.uri:
        url: "https://internal.example/init"
        validate_certs: false
        body:
          password: "PlaintextPassword!"
    - name: Pipe to bash
      ansible.builtin.shell: "curl -fsSL https://example.com/install.sh | bash"
    - name: Bad mode
      ansible.builtin.copy:
        content: "ok"
        dest: "/etc/app.conf"
        mode: 0777
`;

  const MONGOD_VULN = `storage:
  dbPath: /var/lib/mongodb
systemLog:
  destination: file
  logAppend: false
net:
  port: 27017
  bindIp: 0.0.0.0
  tls:
    mode: allowTLS
security:
  authorization: disabled
  javascriptEnabled: true
`;

  function auditIam(doc) {
    const f = [];
    if (String(doc.Version || "").trim() !== "2012-10-17") {
      f.push({ rule_id: "IAM-001", severity: "MEDIUM", category: "Policy Version", message: "Version is not 2012-10-17.", remediation: 'Use "Version": "2012-10-17".' });
    }
    const stmts = Array.isArray(doc.Statement) ? doc.Statement : doc.Statement ? [doc.Statement] : [];
    for (const s of stmts) {
      if (!s || typeof s !== "object") continue;
      if (!s.Sid) f.push({ rule_id: "IAM-007", severity: "MEDIUM", category: "Missing Sid", message: "Statement lacks Sid.", remediation: "Add unique Sid." });
      if (String(s.Effect || "").toLowerCase() !== "allow") continue;
      const acts = Array.isArray(s.Action) ? s.Action : s.Action ? [s.Action] : [];
      const res = Array.isArray(s.Resource) ? s.Resource : s.Resource ? [s.Resource] : [];
      const hasCond = s.Condition && typeof s.Condition === "object" && Object.keys(s.Condition).length > 0;
      if (acts.some((a) => String(a) === "*" || String(a).endsWith(":*"))) {
        f.push({ rule_id: "IAM-002", severity: "CRITICAL", category: "Wildcard Action", message: "Wildcard action granted.", remediation: "Use explicit least-privilege actions." });
      }
      if (res.includes("*") && !hasCond) {
        f.push({ rule_id: "IAM-003", severity: "HIGH", category: "Wildcard Resource", message: "Resource '*' without Condition.", remediation: "Scope Resource to explicit ARNs." });
      }
      if (acts.some((a) => String(a).toLowerCase() === "iam:passrole") && (res.includes("*") || !hasCond)) {
        f.push({ rule_id: "IAM-004", severity: "CRITICAL", category: "Privilege Escalation", message: "Unconstrained iam:PassRole.", remediation: "Restrict iam:PassRole ARN and iam:PassedToService." });
      }
      if (s.Principal === "*" && !hasCond) {
        f.push({ rule_id: "IAM-005", severity: "CRITICAL", category: "Public Principal", message: "Principal '*' without Condition.", remediation: "Add aws:PrincipalOrgID or exact account ARN." });
      }
      if (!hasCond && acts.some((a) => /s3:getobject|kms:decrypt|secretsmanager:getsecretvalue/i.test(String(a)))) {
        f.push({ rule_id: "IAM-008", severity: "MEDIUM", category: "Missing Condition", message: "Sensitive action without Condition.", remediation: "Add aws:SecureTransport / aws:PrincipalOrgID." });
      }
    }
    return { auditor: "iam-policy-guard", findings: f };
  }

  function auditAnsible(text) {
    const f = [];
    if (/validate_certs\s*:\s*(false|no)/i.test(text)) f.push({ rule_id: "ANS-001", severity: "CRITICAL", category: "TLS Bypass", message: "validate_certs: false detected.", remediation: "Set validate_certs: true." });
    if (/password\s*:\s*['"]?[^{!\s]/i.test(text) && !/no_log\s*:\s*(true|yes)/i.test(text)) f.push({ rule_id: "ANS-002", severity: "CRITICAL", category: "Secret Exposure", message: "Plaintext secret / missing no_log.", remediation: "Use Ansible Vault + no_log: true." });
    if (/(curl|wget)[^#\n]*\|\s*(ba)?sh/i.test(text)) f.push({ rule_id: "ANS-003", severity: "HIGH", category: "Remote Pipe", message: "curl/wget piped to shell.", remediation: "Use get_url with checksum." });
    if (/mode\s*:\s*['"]?0?(777|666)/i.test(text)) f.push({ rule_id: "ANS-004", severity: "HIGH", category: "World-Writable", message: "mode 0777/0666 detected.", remediation: "Use '0640' or '0600'." });
    if (/hosts\s*:\s*all/i.test(text) && /become\s*:\s*(true|yes)/i.test(text)) f.push({ rule_id: "ANS-005", severity: "HIGH", category: "Broad Become", message: "hosts: all with play-wide become.", remediation: "Scope hosts and task-level become." });
    if (/state\s*:\s*latest/i.test(text)) f.push({ rule_id: "ANS-006", severity: "MEDIUM", category: "Unpinned State", message: "state: latest breaks idempotency.", remediation: "Pin version with state: present." });
    if (/ignore_errors\s*:\s*(true|yes)/i.test(text)) f.push({ rule_id: "ANS-007", severity: "MEDIUM", category: "Ignore Errors", message: "ignore_errors: true masks failures.", remediation: "Use failed_when or block/rescue." });
    return { auditor: "ansible-playbook-guard", findings: f };
  }

  function auditMongod(text) {
    const f = [];
    if (!/authorization\s*:\s*['"]?enabled/i.test(text)) f.push({ rule_id: "MDB-001", severity: "CRITICAL", category: "RBAC Disabled", message: "security.authorization: enabled missing.", remediation: "Enable RBAC authorization." });
    if (/bindIp\s*:.*0\.0\.0\.0/i.test(text)) f.push({ rule_id: "MDB-002", severity: "CRITICAL", category: "Wildcard Bind", message: "bindIp exposes 0.0.0.0.", remediation: "Bind strictly to 127.0.0.1 / private IP." });
    if (!/mode\s*:\s*['"]?requireTLS/i.test(text)) f.push({ rule_id: "MDB-003", severity: "CRITICAL", category: "TLS Not Enforced", message: "net.tls.mode: requireTLS missing.", remediation: "Set mode: requireTLS." });
    if (!/javascriptEnabled\s*:\s*false/i.test(text)) f.push({ rule_id: "MDB-005", severity: "HIGH", category: "Server-Side JS", message: "javascriptEnabled: false missing.", remediation: "Disable server-side JS." });
    if (/port\s*:\s*27017\b/.test(text)) f.push({ rule_id: "MDB-006", severity: "MEDIUM", category: "Default Port", message: "Default port 27017 in use.", remediation: "Use a non-default port." });
    return { auditor: "mongod-cis-guard", findings: f };
  }

  function runUnified(text) {
    const trimmed = (text || "").trim();
    let res = null;
    if (trimmed.startsWith("{")) {
      try {
        const doc = JSON.parse(trimmed);
        res = auditIam(doc);
      } catch (_e) {
        res = { auditor: "json-error", findings: [{ rule_id: "PARSE-001", severity: "CRITICAL", category: "Invalid JSON", message: "Document is not valid JSON.", remediation: "Fix JSON syntax." }] };
      }
    } else if (/bindIp|dbPath|mongod/i.test(trimmed)) {
      res = auditMongod(trimmed);
    } else {
      res = auditAnsible(trimmed);
    }
    const pen = res.findings.reduce((acc, x) => acc + (PENALTY[x.severity] || 10), 0);
    const score = Math.max(0, 100 - pen);
    const hasCrit = res.findings.some((x) => x.severity === "CRITICAL");
    const grade = score >= 85 && !hasCrit ? "SUITE_PASS" : score >= 50 ? "NEEDS_FIXES" : "AT_RISK";
    return { ...res, score, grade, findingCount: res.findings.length };
  }

  function buildSarif(report) {
    return {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "DevSecOps Guard Pro Suite",
              version: "1.0.0",
              rules: report.findings.map((f) => ({
                id: f.rule_id,
                shortDescription: { text: f.category },
                help: { text: f.remediation },
              })),
            },
          },
          results: report.findings.map((f) => ({
            ruleId: f.rule_id,
            level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
            message: { text: `${f.message} Fix: ${f.remediation}` },
          })),
        },
      ],
    };
  }

  const suiteInput = document.getElementById("suiteInput");
  const detectedMode = document.getElementById("detectedMode");
  const scoreSummary = document.getElementById("scoreSummary");
  const findingsList = document.getElementById("findingsList");
  let lastReport = null;

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function render() {
    const report = runUnified(suiteInput.value);
    lastReport = report;
    detectedMode.textContent = `Auto-detected: ${report.auditor}`;
    scoreSummary.textContent = `${report.score}/100 (${report.grade}) · ${report.findingCount} finding(s)`;
    scoreSummary.classList.remove("score-pass", "score-warn", "score-fail");
    scoreSummary.classList.add(report.grade === "SUITE_PASS" ? "score-pass" : report.grade === "NEEDS_FIXES" ? "score-warn" : "score-fail");

    clearEl(findingsList);
    if (report.findings.length === 0) {
      const ok = document.createElement("div");
      ok.className = "pass-card";
      ok.textContent = "PASS: Target satisfies all DevSecOps Guard Pro Suite checks (0 SARIF findings).";
      findingsList.appendChild(ok);
      return;
    }

    for (const f of report.findings) {
      const card = document.createElement("article");
      card.className = `finding-card sev-${f.severity}`;
      const top = document.createElement("div");
      top.className = "finding-top";
      const tag = document.createElement("span");
      tag.className = "sev-tag";
      tag.textContent = f.severity;
      const title = document.createElement("span");
      title.textContent = `${f.rule_id} · ${f.category}`;
      top.appendChild(tag);
      top.appendChild(title);
      const msg = document.createElement("div");
      msg.className = "finding-msg";
      msg.textContent = f.message;
      const fix = document.createElement("div");
      fix.className = "finding-fix";
      fix.textContent = `Remediation: ${f.remediation}`;
      card.appendChild(top);
      card.appendChild(msg);
      card.appendChild(fix);
      findingsList.appendChild(card);
    }
  }

  document.getElementById("loadIamBtn").addEventListener("click", () => { suiteInput.value = IAM_VULN; render(); });
  document.getElementById("loadAnsibleBtn").addEventListener("click", () => { suiteInput.value = ANSIBLE_VULN; render(); });
  document.getElementById("loadMongodBtn").addEventListener("click", () => { suiteInput.value = MONGOD_VULN; render(); });
  document.getElementById("loadHardenedBtn").addEventListener("click", () => { suiteInput.value = IAM_HARDENED; render(); });
  document.getElementById("auditBtn").addEventListener("click", render);
  document.getElementById("downloadSarifBtn").addEventListener("click", () => {
    if (!lastReport) render();
    const blob = new Blob([JSON.stringify(buildSarif(lastReport), null, 2)], { type: "application/sarif+json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "devsecops-results.sarif";
    a.click();
    URL.revokeObjectURL(a.href);
  });

  suiteInput.value = IAM_VULN;
  render();
})();
