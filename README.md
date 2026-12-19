# Sentinel SOC Lite

A lightweight defensive security analytics project that parses authentication logs, detects suspicious login patterns, and generates investigation-ready JSON and CSV reports. The current `main` implementation is a Python command-line tool. A larger SOC triage-platform upgrade is proposed separately in draft PR #1.

> **Project status:** Working educational CLI on `main`. The API, database, React dashboard, and Docker-based SOC v2 described in PR #1 are proposed changes and must not be treated as merged or validated functionality.

## Problem

Authentication logs contain useful indicators of account abuse, but manual review is slow and inconsistent. Sentinel SOC Lite demonstrates a transparent, reproducible pipeline for validating authentication events, identifying suspicious patterns, assigning severity, and producing evidence for analyst review.

## What has been accomplished

### Current implementation on `main`

- **Input parsing and validation**
  - Parses the documented timestamp / username / IP / status log format.
  - Validates timestamps, IPv4 and IPv6 addresses, and SUCCESS / FAILED status values.
  - Preserves valid records while recording malformed lines with line numbers and reasons.
- **Detection rules**
  - Repeated failures from a source IP.
  - Brute-force patterns using a configurable time window and threshold.
  - Successful authentication after repeated recent failures.
  - Multiple usernames targeted from one source IP.
  - Severity levels and recommended investigation actions.
  - Stable alert identifiers derived from alert attributes.
- **Reporting**
  - JSON report with log statistics, malformed records, alerts, severity totals, and recommended actions.
  - CSV export suitable for spreadsheet review.
  - CLI summary and diagnostic mode.
- **Engineering structure**
  - Parser, detector, reporter, utilities, and CLI orchestration are separated into modules.
  - Unit tests cover parsing, detection, and report generation.
  - Uses Python standard-library components; no third-party runtime package is required by the current CLI.

### Current architecture

```text
Authentication log
       |
       v
src/log_parser.py  ---> valid events + malformed-line diagnostics
       |
       v
src/detector.py    ---> suspicious activity alerts
       |
       v
src/reporter.py    ---> JSON + CSV reports
       |
       v
src/main.py        ---> CLI summary and exit status
```

### Detection rules currently documented

| Detection | Current documented condition | Severity |
|---|---|---|
| Repeated failures | 3 or 4 failures from one IP within 5 minutes | Medium |
| Brute-force pattern | At least 5 failures from one IP within 5 minutes | High |
| Successful login after failures | Success after at least 5 recent failures from the same IP | Critical |
| Multiple usernames targeted | At least 5 distinct usernames from one IP within 10 minutes | High |

These are heuristic signals for investigation, not proof that an IP address or user is malicious.

## Technology stack

- Python 3.10+
- `ipaddress`, `datetime`, `collections`, `dataclasses`
- JSON and CSV reporting
- `argparse` and `logging`
- `unittest`

## Run locally

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m src.main --input data/auth.log
```

Choose an output directory or inspect malformed records:

```powershell
py -m src.main --input data/auth.log --output reports
py -m src.main --input data/sample_malformed.log --verbose
py -m src.main --help
```

Run tests:

```powershell
py -m unittest discover -s tests -v
```

## Known limitations of the current `main` implementation

- It is a batch-oriented CLI, not a live SIEM or continuously running SOC service.
- It accepts the documented authentication-log format rather than a broad set of vendor formats.
- Timestamps are parsed as naive datetimes; timezone normalization and explicit UTC policy are not yet part of the baseline parser.
- Detection is rule-based and can produce false positives; rules need tuning against representative data.
- There is no persistent event store, user authentication, analyst case management, or web dashboard on the baseline CLI.
- There is no threat-intelligence enrichment or automated response.
- The bundled data is synthetic and does not establish real-world detection performance.

## Development roadmap

### P0 — Validate the existing baseline

- [ ] Run the complete unit test suite on a clean Python environment and record the actual result.
- [ ] Add test coverage for boundary timestamps, out-of-order events, duplicate events, IPv6, empty files, and malformed input.
- [ ] Define and document the timestamp timezone policy.
- [ ] Add input-size limits and robust handling for unusually long lines and usernames.
- [ ] Neutralize spreadsheet formulas in CSV fields before exporting untrusted values.
- [ ] Add deterministic end-to-end tests that verify the CLI exit codes and report contents.

### P1 — Complete the proposed SOC v2 (draft PR #1)

- [ ] Review and validate the draft PR before merging; it proposes parser hardening, additional rules, FastAPI, persistence, a React triage dashboard, Docker, and CI.
- [ ] Execute backend tests and frontend production build; the PR description records that these checks had not yet been run.
- [ ] Add API authentication and authorization before exposing any endpoint.
- [ ] Add database migrations, schema constraints, pagination, and retention policies.
- [ ] Add persistent cross-batch event correlation instead of relying only on an ingestion batch.
- [ ] Add incident ownership, status history, analyst notes, and evidence references.
- [ ] Add audit logging for analyst actions and administrative changes.

### P2 — Make it credible as a security engineering project

- [ ] Add parsers for one or two real-world formats such as Linux SSH authentication logs and Windows event exports.
- [ ] Add a replayable log-ingestion pipeline with bounded queues and backpressure.
- [ ] Add alert deduplication, suppression, and configurable rule thresholds.
- [ ] Map detections to relevant MITRE ATT&CK techniques with explicit rationale.
- [ ] Add integration tests, load tests, and dependency/security scanning in CI.
- [ ] Add a reproducible Docker Compose setup and deployment guide.
- [ ] Create a demo dataset with documented expected detections and false-positive cases.
- [ ] Publish measured results: events processed per second, detection latency, precision, recall, and false-positive rate on a labelled dataset.

## Definition of done for a resume-ready release

- [ ] Clean install and documented one-command local startup.
- [ ] Automated tests pass in CI.
- [ ] API and dashboard work end-to-end if SOC v2 is merged.
- [ ] Authentication, authorization, audit history, and safe defaults are implemented before public deployment.
- [ ] A short demo shows log ingestion, alert evidence, analyst triage, and report export.
- [ ] Screenshots, architecture diagram, sample data, and limitations are documented.
- [ ] README claims match the code on the released branch.

## Resume-ready project description

**Sentinel SOC Lite — Defensive Authentication Log Analysis and SOC Triage Platform**

Built a Python-based authentication log analysis tool that validates security events, detects brute-force and account-targeting patterns using configurable time windows, assigns alert severity, and generates structured JSON/CSV investigation reports. Extend the description with FastAPI, persistence, React, Docker, or ATT&CK only after those components are merged and verified.

## Responsible-use note

This project is for defensive security education and authorized log analysis. Alerts indicate activity that may warrant investigation; they do not establish malicious intent.
