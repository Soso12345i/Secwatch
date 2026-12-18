#!/usr/bin/env python3
"""SecWatch - lightweight SSH auth-log analyzer (defensive / blue-team tool).

Detects brute force, password spraying, root targeting, and successful
logins following repeated failures. Findings are mapped to MITRE ATT&CK.
No third-party dependencies.
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime

LINE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+"
    r"sshd\[\d+\]:\s+(?P<msg>.*)$"
)
FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.:a-fA-F]+) port"
)
ACCEPTED = re.compile(
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port"
)

MITRE = {
    "brute_force": ("T1110.001", "Brute Force: Password Guessing"),
    "spraying": ("T1110.003", "Brute Force: Password Spraying"),
    "root_targeting": ("T1078.003", "Valid Accounts: Local Accounts"),
    "compromise": ("T1078", "Valid Accounts"),
}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def parse_line(line, year):
    """Return an event dict for a failed/accepted sshd line, else None."""
    m = LINE.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(
        f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S"
    )
    for kind, rx in (("failed", FAILED), ("accepted", ACCEPTED)):
        x = rx.search(m["msg"])
        if x:
            return {"ts": ts, "kind": kind, "user": x["user"], "ip": x["ip"]}
    return None


def parse_file(path, year=None):
    year = year or datetime.now().year
    events = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_line(line, year)
            if ev:
                events.append(ev)
    return events


def max_in_window(times, window):
    """Largest number of timestamps (sorted, in seconds) inside any window."""
    best, j = 0, 0
    for i, t in enumerate(times):
        while t - times[j] > window:
            j += 1
        best = max(best, i - j + 1)
    return best


def _alert(rule, severity, ip, details):
    tid, tname = MITRE[rule]
    return {
        "rule": rule, "severity": severity, "ip": ip,
        "mitre": f"{tid} - {tname}", "details": details,
    }


def analyze(events, threshold=5, window=300, spray_users=5):
    fails = defaultdict(list)
    users = defaultdict(set)
    root_fails = defaultdict(int)
    accepted = []
    for e in events:
        if e["kind"] == "failed":
            fails[e["ip"]].append(e["ts"].timestamp())
            users[e["ip"]].add(e["user"])
            if e["user"] == "root":
                root_fails[e["ip"]] += 1
        else:
            accepted.append(e)

    alerts = []
    for ip, ts in fails.items():
        ts.sort()
        peak = max_in_window(ts, window)
        if peak >= threshold:
            sev = "HIGH" if peak >= threshold * 4 else "MEDIUM"
            alerts.append(_alert(
                "brute_force", sev, ip,
                f"{peak} failed logins within {window}s ({len(ts)} total)"))
        if len(users[ip]) >= spray_users:
            alerts.append(_alert(
                "spraying", "HIGH", ip,
                f"{len(users[ip])} distinct usernames tried from one IP"))
        if root_fails[ip] >= 3:
            alerts.append(_alert(
                "root_targeting", "MEDIUM", ip,
                f"{root_fails[ip]} failed attempts against root"))

    for e in accepted:
        t = e["ts"].timestamp()
        prior = [x for x in fails.get(e["ip"], []) if t - 3600 <= x <= t]
        if len(prior) >= 3:
            alerts.append(_alert(
                "compromise", "CRITICAL", e["ip"],
                f"Successful login as '{e['user']}' after {len(prior)} "
                f"failures in the previous hour - possible account takeover"))

    alerts.sort(key=lambda a: (SEV_ORDER[a["severity"]], a["ip"]))
    stats = {
        "events": len(events),
        "failed_logins": sum(len(v) for v in fails.values()),
        "successful_logins": len(accepted),
        "unique_attacker_ips": len(fails),
    }
    return {"stats": stats, "alerts": alerts}


RECOMMEND = {
    "brute_force": "Block the IP (fail2ban/firewall) and enforce rate limiting.",
    "spraying": "Enable MFA and account lockout; review targeted accounts.",
    "root_targeting": "Set PermitRootLogin no in sshd_config.",
    "compromise": "Disable the account, reset credentials, investigate the session.",
}


def to_markdown(result):
    s = result["stats"]
    out = ["# SecWatch Security Report", "",
           f"- Events analyzed: **{s['events']}**",
           f"- Failed logins: **{s['failed_logins']}**",
           f"- Successful logins: **{s['successful_logins']}**",
           f"- Unique source IPs with failures: **{s['unique_attacker_ips']}**",
           "", "## Findings", ""]
    if not result["alerts"]:
        out.append("No suspicious activity detected.")
    for a in result["alerts"]:
        out += [f"### [{a['severity']}] {a['rule']} - {a['ip']}",
                f"- Detail: {a['details']}",
                f"- MITRE ATT&CK: {a['mitre']}",
                f"- Recommendation: {RECOMMEND[a['rule']]}", ""]
    return "\n".join(out)


def main(argv=None):
    p = argparse.ArgumentParser(description="Analyze SSH auth logs for attacks.")
    p.add_argument("logfile")
    p.add_argument("--threshold", type=int, default=5, help="failures per window")
    p.add_argument("--window", type=int, default=300, help="window in seconds")
    p.add_argument("--spray-users", type=int, default=5)
    p.add_argument("--year", type=int, help="log year (default: current)")
    p.add_argument("--json", metavar="FILE", help="write JSON report")
    p.add_argument("--md", metavar="FILE", help="write Markdown report")
    a = p.parse_args(argv)

    result = analyze(parse_file(a.logfile, a.year),
                     a.threshold, a.window, a.spray_users)
    report = to_markdown(result)
    print(report)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(result, f, indent=2)
    if a.md:
        with open(a.md, "w") as f:
            f.write(report)
    return 1 if any(x["severity"] in ("CRITICAL", "HIGH")
                    for x in result["alerts"]) else 0


if __name__ == "__main__":
    sys.exit(main())
