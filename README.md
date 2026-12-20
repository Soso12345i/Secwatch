# SecWatch - SSH Log Analyzer & Threat Detector

A lightweight, dependency-free Python tool that analyzes Linux `sshd` authentication logs, detects common attacks, and maps each finding to the **MITRE ATT&CK** framework with remediation advice.

## Detections

| Rule | Severity | MITRE ATT&CK |
|---|---|---|
| Brute force (N failures in a time window) | MEDIUM/HIGH | T1110.001 |
| Password spraying (many usernames, one IP) | HIGH | T1110.003 |
| Root account targeting | MEDIUM | T1078.003 |
| Successful login after repeated failures | CRITICAL | T1078 |

## Getting Started

**Requirements:** Python 3.8+ (no extra libraries needed).

1. Download the project: click **Code** then **Download ZIP**, or clone it:

```bash
git clone https://github.com/Soso12345i/secwatch.git
cd secwatch
```

2. Generate a sample log containing simulated attacks:

```bash
python generate_sample_log.py
```

3. Analyze it:

```bash
python secwatch.py sample_auth.log
```

4. To analyze a real server log (Linux):

```bash
python secwatch.py /var/log/auth.log
```

On Mac/Linux use `python3` instead of `python`.

## Options

```bash
python secwatch.py sample_auth.log --md report.md --json report.json
python secwatch.py /var/log/auth.log --threshold 8 --window 120
```

Exit code is `1` when HIGH/CRITICAL findings exist, so it can be used in CI or cron alerting.

## Example Output

```
[CRITICAL] compromise - 192.0.2.99
Successful login as 'deploy' after 8 failures - possible account takeover
MITRE ATT&CK: T1078 - Valid Accounts
```

See `sample_report.md` for a full report.

## Skills demonstrated

Log analysis, threat detection engineering, MITRE ATT&CK mapping, sliding-window algorithms, regex parsing, incident-response reporting.

## Ideas for extension

GeoIP enrichment, Windows Event Log support, auto-blocking via fail2ban/iptables, Slack/email alerts, web dashboard.
