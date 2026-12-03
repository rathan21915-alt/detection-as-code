# detection-as-code

Detection rules for **Microsoft Sentinel (KQL)** and **Splunk (SPL)** stored as version-controlled YAML, mapped to **MITRE ATT&CK**, linted in CI, with an auto-generated coverage report.

> **Portfolio project.** Independently written rules using public log schemas (Entra ID SigninLogs/AuditLogs, Defender DeviceProcessEvents). No employer or client rules, data, or tuning are included. Developed with AI-assisted coding.

## Business problem

Detection logic that lives only in a SIEM console is hard to review, test, or roll back, and nobody can say which ATT&CK techniques are covered. Treating detections like code gives peer review, a change history, consistent metadata (severity, false positives, response steps) and a coverage map.

## How it works

```mermaid
flowchart LR
  R[rules/*.yaml<br/>KQL + SPL + ATT&CK + response] --> L[detlint<br/>schema, ATT&CK IDs, duplicates]
  L -->|pass| C[COVERAGE.md]
  L -->|fail| X[PR blocked]
  C --> D[Deploy to Sentinel / Splunk<br/>future step]
```

## Rules

| ID | Detection | ATT&CK | Severity |
|---|---|---|---|
| DET-0001 | Brute force / password spray followed by successful sign-in | T1110.003, T1078.004 | high |
| DET-0002 | Privileged directory role assigned | T1098.003, T1078.004 | medium |
| DET-0003 | Encoded PowerShell command line | T1059.001, T1027 | medium |

Every rule must include: ATT&CK mapping, data source, at least one query, expected false positives, and response steps.

## Quick start

```bash
pip install -r requirements-dev.txt
pytest -q
python -m detlint.lint rules --coverage COVERAGE.md
```

Sample output: [`COVERAGE.md`](COVERAGE.md)

## Rule format

```yaml
id: DET-0003
title: Encoded PowerShell command line
status: testing            # experimental | testing | production | deprecated
severity: medium           # low | medium | high | critical
mitre:
  - {tactic: execution, technique: T1059.001}
queries:
  kql: DeviceProcessEvents | where ...
  spl: index=edr process_name=powershell.exe ...
false_positives: [...]
response: [...]
```

## Limitations and next steps

- The linter validates structure and ATT&CK IDs; it does not execute queries. Next: replay synthetic log samples against each rule.
- Next: Sigma conversion, deployment to Sentinel via ARM/Bicep or the Sentinel API, and AI-workload detections (e.g., anomalous Azure OpenAI usage).

## License

MIT
