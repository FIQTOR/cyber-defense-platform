# Integration matrix

This matrix records verified upstream interfaces and honest coverage limits for
version 0.1.0. References were checked in December 2026.

| Source | Upstream license | Interface used | Adapter status | Covered | Not covered by this adapter |
| --- | --- | --- | --- | --- | --- |
| OWASP ZAP | Apache-2.0 | `zap-baseline.py -t URL -J report.json` | Implemented | Passive baseline alerts: headers, cookies, CORS-related rules, CSRF token presence, TLS-related passive rules, authentication-related passive rules where ZAP reports them | Active attacks, general rate-limit testing, authenticated scans by default, full scan policy management |
| Semgrep | LGPL-2.1 (CE) | `semgrep scan --config ... --json --output ...` | Implemented | SAST results including CWE metadata, SQL injection, XSS, authz, crypto, hardcoded credentials, API issues, depending on the selected rules | Rule quality and rule licenses are the operator's responsibility; no auto-fix is applied |
| Trivy | Apache-2.0 | `trivy fs`, `trivy image`, and `trivy fs --format cyclonedx` | Implemented | Dependency and image vulnerabilities, IaC misconfiguration, Trivy secret findings, CycloneDX SBOM artifact | Runtime protection; database freshness depends on the Trivy cache/network |
| Gitleaks | MIT | `gitleaks git` / `gitleaks dir` with JSON report and `--redact` | Implemented | API keys, database credentials, tokens, private keys in Git history or directories | Secret validation: Gitleaks does not verify live credentials |
| TruffleHog | AGPL-3.0 | `trufflehog git file://...` / `filesystem ... --json --no-update` | Implemented | Secret detection with verification status; JSON lines parsed without storing raw secret values | GitHub/GitLab/S3 and other remote sources are not exposed in 0.1.0; very large stdout is capped |
| Wazuh | GPL-2.0 (with AGPL-3.0 engine components) | Wazuh `alerts.json` JSON-lines file | Implemented | Alert ingestion, rule severity, agent and rule context, suspicious process/log/intrusion signals present in Wazuh alerts | Wazuh deployment, agent management, active response, Wazuh API queries, configuration audit beyond Wazuh alerts |
| CrowdSec | MIT | `cscli alerts list --output json --limit N` | Implemented | Local alerts with scenarios, source IPs, decisions, timestamps | Applying decisions, firewall remediation, remote LAPI credentials and console features |
| Falco | Apache-2.0 | Falco JSON alert lines from a file | Implemented | Runtime alerts: suspicious processes, container events, host events with tags and selected output fields | Falco driver/eBPF deployment, live gRPC streaming (`grpc_output` was removed in Falco 0.44) |
| OWASP ASVS | CC BY-SA 4.0 | Official ASVS 5.0 flat JSON plus official CWE mapping data | Implemented | CWE to ASVS requirement references and URLs | ASVS verification is not automated; an ASVS ID means the mapped requirement is relevant, not that it passed or failed |
| OWASP Cheat Sheet Series | CC BY-SA 4.0 | Official website links, mapped by CWE | Implemented | Remediation reference links for common weakness classes | It is not a scanner and does not provide an API |

## Verified command details

### Semgrep

- Official docs: <https://docs.semgrep.dev/cli-reference>
- Output: `semgrep scan --json --output <file>`.
- Result fields used: `check_id`, `path`, `start.line`, `end.line`, `extra.message`,
  `extra.severity`, `extra.lines`, `extra.fix`, `extra.metadata.cwe`,
  `extra.metadata.confidence`, `extra.metadata.references`.
- License: Semgrep CE engine is LGPL-2.1. Rules can have other licenses. Set
  `SEMGREP_CONFIG` to a reviewed ruleset. The example uses `p/default`, which
  fetches Semgrep registry rules. Review rule licenses before production use.

### Trivy

- Official docs: <https://trivy.dev/docs/latest/guide/supply-chain/sbom>,
  <https://trivy.dev/docs/latest/guide/target/filesystem>,
  <https://trivy.dev/docs/latest/guide/configuration/reporting>
- Commands: `trivy fs --scanners vuln,misconfig,secret --format json --output <file> <path>`,
  `trivy image --scanners vuln --format json --output <file> <image>`,
  `trivy fs --format cyclonedx --output <file> <path>`.
- Result fields used: `Results[].Target`, `Class`, `Type`,
  `Vulnerabilities[]`, `Misconfigurations[]`, `Secrets[]`, and `ArtifactName`.
- License: Apache-2.0.

### Gitleaks

- Official docs: <https://github.com/gitleaks/gitleaks>
- Commands: `gitleaks git --report-format json --report-path <file> --redact --no-banner <repo>`
  and `gitleaks dir ... <path>`. Pre-commit uses
  `gitleaks git --pre-commit --staged --redact --verbose`.
- Result fields used: `RuleID`, `Description`, `File`, `StartLine`, `EndLine`,
  `Commit`, `Author`, `Date`, `Tags`, `Fingerprint`. Secret, Match, and Line
  values are never copied into evidence.
- License: MIT.

### TruffleHog

- Official docs: <https://github.com/trufflesecurity/trufflehog>
- Commands: `trufflehog git file://<repo> --json --no-update` and
  `trufflehog filesystem <path> --json --no-update`.
- Output is JSON lines. Fields used: `DetectorName`, `DetectorType`, `Verified`,
  `SourceMetadata`, and `Redacted`. Raw, RawV2, and unredacted source content
  are discarded.
- Exit codes: 0 for no results or errors unless `--fail-on-scan-errors` is set;
  1 for fatal error; 183 only with `--fail`. The adapter does not use `--fail`.
- License: AGPL-3.0 since v3. The adapter invokes the tool as a separate
  process; review AGPL obligations before distributing a bundled image.

### OWASP ZAP

- Official docs: <https://www.zaproxy.org/docs/docker/baseline-scan/>
- Command: `zap-baseline.py -t <url> -J <file> -I` with optional `-m <minutes>`.
  `-I` prevents exit code 2 when warnings exist.
- Exit codes: 0 success, 1 at least one FAIL, 2 at least one WARN without FAIL,
  3 other failure. The adapter accepts 0, 1, and 2, and still requires a valid
  report. Exit code 1 means a rule configured as FAIL fired; the scan itself
  completed and its alerts are findings to triage.
- Result fields used: `site[].alerts[]` with `pluginid`, `alert`, `name`,
  `riskcode`, `confidence`, `desc`, `instances[]`, `solution`, `reference`,
  `cweid`.
- License: Apache-2.0. The baseline script is in the official ZAP Docker image.

### Wazuh

- Official docs: <https://documentation.wazuh.com/current/user-manual/manager/alert-management.html>
- Default alert log: `/var/ossec/logs/alerts/alerts.json`. JSON-lines.
- Fields used: `id`, `timestamp`, `rule.id`, `rule.level`, `rule.description`,
  `agent.id`, `agent.name`, `agent.ip`, `location`, `full_log`, `data`,
  `rule.mitre`.
- License: GPL-2.0 for most code; some engine and shared components are
  AGPL-3.0-or-later or dual-licensed.

### CrowdSec

- Official docs: <https://docs.crowdsec.net/docs/cscli/cscli_alerts_list/>
- Command: `cscli alerts list --output json --limit <N>`.
- Fields used: `id`, `scenario`, `message`, `source`, `decisions`, `created_at`,
  `meta`, `events_count`.
- License: MIT.

### Falco

- Official docs: <https://falco.org/docs/outputs/channels/>
- Interface: JSON alert lines from Falco's file output (`json_output: true`).
  Falco 0.44 removed the gRPC output channel, so CDP does not depend on it.
- Fields used: `time`, `rule`, `priority`, `output`, `hostname`, `tags`,
  `output_fields`.
- License: Apache-2.0.

### OWASP ASVS and Cheat Sheet Series

- ASVS 5.0.0 official data:
  <https://github.com/OWASP/ASVS/tree/master/5.0/docs_en>
  and mapping data in <https://github.com/OWASP/ASVS/tree/master/5.0/mappings>.
- `data/asvs-5.0-flat.json` is an unmodified copy of the official English flat
  JSON. `data/asvs-cwe-map.json` is derived from the official
  `v5.0.be_cwe_mapping.json` and `mapping_v5.0.be_to_v5.0.0.yml`.
- Cheat Sheet links point to <https://cheatsheetseries.owasp.org>. The mapping
  from CWE to cheat sheet page is maintained in `src/knowledge/cheatsheets.ts`.
- Both projects use CC BY-SA 4.0. See `NOTICE`.
