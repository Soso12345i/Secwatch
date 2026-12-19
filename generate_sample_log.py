#!/usr/bin/env python3
"""Generate a synthetic sshd auth.log with simulated attacks for testing."""
import random
from datetime import datetime, timedelta

random.seed(7)
HOST = "web01"
lines = []


def add(ts, msg):
    pid = random.randint(1000, 9999)
    lines.append((ts, f"{ts:%b %e %H:%M:%S} {HOST} sshd[{pid}]: {msg}"))


base = datetime(2026, 12, 18, 8, 0, 0)

# Normal activity
for i in range(15):
    t = base + timedelta(minutes=random.randint(0, 600))
    u = random.choice(["alice", "bob", "deploy"])
    add(t, f"Accepted publickey for {u} from 10.0.0.{random.randint(2, 20)} port 50022 ssh2")

# Brute force (single user, fast)
t = base + timedelta(hours=2)
for i in range(40):
    add(t + timedelta(seconds=i * 3),
        "Failed password for root from 203.0.113.50 port 41022 ssh2")

# Password spraying (many usernames)
t = base + timedelta(hours=4)
for i, u in enumerate(["admin", "test", "oracle", "ubuntu", "guest", "git",
                       "postgres", "ftp", "user", "support", "backup", "pi"]):
    add(t + timedelta(seconds=i * 20),
        f"Failed password for invalid user {u} from 198.51.100.7 port 3322 ssh2")

# Successful login after failures (takeover scenario)
t = base + timedelta(hours=6)
for i in range(8):
    add(t + timedelta(seconds=i * 10),
        "Failed password for deploy from 192.0.2.99 port 5555 ssh2")
add(t + timedelta(seconds=100),
    "Accepted password for deploy from 192.0.2.99 port 5555 ssh2")

lines.sort(key=lambda x: x[0])
with open("sample_auth.log", "w") as f:
    f.write("\n".join(l for _, l in lines) + "\n")
print(f"Wrote {len(lines)} lines to sample_auth.log")
