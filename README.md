# SecWatch - SSH Log Analyzer & Threat Detector

A lightweight, dependency-free Python tool that analyzes Linux `sshd` authentication logs, detects common attacks, and maps each finding to the **MITRE ATT&CK** framework with remediation advice.

## Detections

| Rule | Severity | MITRE ATT&CK |
|---|---|---|
| Brute force (N failures in a time window) | MEDIUM/HIGH | T1110.001 |
| Password spraying (many usernames, one IP) | HIGH | T1110.003 |
| Root account targeting | MEDIUM | T1078.003 |
| Successful login after repeated failures | CRITICAL | T1078 |

## Usage

```bash
python generate_sample_log.py
python secwatch.py sample_auth.log --md report.md --json report.json
python secwatch.py /var/log/auth.log --threshold 8 --window 120
