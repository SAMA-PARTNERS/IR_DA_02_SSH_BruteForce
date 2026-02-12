# Instructor Notes — IR‑DA‑02

## Expected answers
- IOC 1 (source IP): **10.10.50.30** → `ORYX{IRDA02_SRCIP_10.10.50.30}`
- IOC 2 (compromised account): **svc_backup**
- IOC 3 (post-auth action flag): `ORYX{IRDA02_POSTAUTH_CURL}`
- PCAP marker: `ORYX{IRDA02_PCAP_SSH_SESSIONS_3}`
- MITRE mapping: **T1110 Brute Force**

## Suggested facilitation talking points
- Focus on evidence quality: show the exact log line that supports your conclusion.
- Brute force evidence in auth.log usually appears as `Failed password` (valid user) or `Invalid user` (non-existent).
- The first `Accepted password` line is a key pivot: after that, look for `session opened` and any `sudo:` lines.
- Corroboration: PCAP should support the story (connections to tcp/22 from the same source IP) even if application payload is encrypted.

## Common pitfalls
- Confusing `Invalid user` noise with successful access.
- Reporting a username without confirming `Accepted password`.
- Ignoring timezone / timestamp consistency: keep a single reference window.

## Stretch discussion (optional)
- What additional telemetry would you want? (EDR, auditd, command logs, firewall logs)
- Containment options: disable account, rotate credentials, block IP, enforce MFA, rate-limit SSH.
