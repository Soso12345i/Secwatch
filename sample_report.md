# SecWatch Security Report

- Events analyzed: **76**
- Failed logins: **60**
- Successful logins: **16**
- Unique source IPs with failures: **3**

## Findings

### [CRITICAL] compromise - 192.0.2.99
- Detail: Successful login as 'deploy' after 8 failures in the previous hour - possible account takeover
- MITRE ATT&CK: T1078 - Valid Accounts
- Recommendation: Disable the account, reset credentials, investigate the session.

### [HIGH] spraying - 198.51.100.7
- Detail: 12 distinct usernames tried from one IP
- MITRE ATT&CK: T1110.003 - Brute Force: Password Spraying
- Recommendation: Enable MFA and account lockout; review targeted accounts.

### [HIGH] brute_force - 203.0.113.50
- Detail: 40 failed logins within 300s (40 total)
- MITRE ATT&CK: T1110.001 - Brute Force: Password Guessing
- Recommendation: Block the IP (fail2ban/firewall) and enforce rate limiting.

### [MEDIUM] brute_force - 192.0.2.99
- Detail: 8 failed logins within 300s (8 total)
- MITRE ATT&CK: T1110.001 - Brute Force: Password Guessing
- Recommendation: Block the IP (fail2ban/firewall) and enforce rate limiting.

### [MEDIUM] brute_force - 198.51.100.7
- Detail: 12 failed logins within 300s (12 total)
- MITRE ATT&CK: T1110.001 - Brute Force: Password Guessing
- Recommendation: Block the IP (fail2ban/firewall) and enforce rate limiting.

### [MEDIUM] root_targeting - 203.0.113.50
- Detail: 40 failed attempts against root
- MITRE ATT&CK: T1078.003 - Valid Accounts: Local Accounts
- Recommendation: Set PermitRootLogin no in sshd_config.
