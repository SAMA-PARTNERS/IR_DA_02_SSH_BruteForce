# IR‑DA‑02 — SSH Brute Force & Post‑Auth Triage (Linear)

This lab is part of **Detection & Analysis**. Learners investigate an SSH brute‑force event against **srv01**, extract defensible IOCs from host logs, corroborate with a PCAP, and produce an escalation-ready triage summary.

## Topology (10.10.50.0/24)

- **analyst** (Ubuntu) — trainee workstation (console access)
- **srv01** (Debian) — target host (SSH evidence in /var/log/auth.log)
- **attacker** (Kali) — attacker node (present for realism)

## Evidence

- **srv01 auth log**: `/var/log/auth.log` (large, seeded with noise + attack timeline)
- **PCAP (analyst)**: `/home/user/case/ir-da-02_ssh_traffic.pcap`

> Note: hostnames are pre-mapped in `/etc/hosts` by provisioning, so `ping srv01` works without DNS.

## Deployment (high level)

CyberRangeCZ imports sandboxes from **Git**:
1. Push the contents of this folder to a Git repository.
2. In the platform UI: **Sandboxes → Definition → Create**, provide Git URL + revision.
3. Import training: **Trainings → Definition → Linear → Upload** and upload `training.json`.
4. Create a **Training Instance** using the created Sandbox Definition and Training Definition.

A detailed admin guide with screenshots is included in `docs/IR_DA_02_Spec_v1.5.docx`.

## Quick verification after provisioning

From the analyst console:
```bash
ping -c 2 srv01
ls -la /home/user/case
tshark -r /home/user/case/ir-da-02_ssh_traffic.pcap -c 5
```

## Version

v1.1
