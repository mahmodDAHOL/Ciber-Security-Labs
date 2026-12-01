# Incident / Forensic Report: Compromise of `prod-erp`

| | |
|---|---|
| **Incident** | Lab 12 — Linux host compromise (DFIR investigation) |
| **Affected host** | `prod-erp` (seized Linux server) |
| **Analyst** | Mahmod Aldahol |
| **Date** | 2026-11-14 |
| **Severity** | **Critical** — confirmed intrusion, malware, and root-level persistence |
| **Status** | Reconstructed from host artifacts |

> Lab exercise. Values (IPs, hash, flags) are from this run and regenerate on reset — they prove the
> investigation, not secrets.

## 1. Executive summary
`prod-erp` was compromised overnight. Working from the seized host, I reconstructed the whole intrusion: an
attacker **brute-forced SSH** and logged in as root, **dropped malware** into `/dev/shm` (a Python reverse
shell that beacons to a C2 server), and set up **two persistence mechanisms** — a hidden uid-0 backdoor account
and a root cron job that relaunches the malware. I produced the IOCs the SOC needs to hunt for this elsewhere
(§3) and the containment/eradication steps (§5). The attacker used `/dev/shm` precisely because it's volatile,
which is exactly why *order of volatility* matters in DFIR.

## 2. Timeline (reconstructed)
| Time (Oct 21) | Event | Evidence |
|------|-------|----------|
| 02:11–02:12 | SSH brute force against root | `auth.log` — repeated `Failed password for root from <attacker IP>` |
| 02:14:37 | Successful root login | `auth.log` — `Accepted password for root from <attacker IP>` |
| 02:14+ | Recon + malware drop | `/root/.bash_history` — `id`, `uname -a`, `wget ... -O /dev/shm/.update` |
| 02:14+ | Persistence established | `useradd -o -u 0 ... sysupdate`; `/etc/cron.d/sysupdate` |

## 3. Indicators of Compromise (IOCs)
| Type | Value (this run) | How found |
|------|------------------|-----------|
| Attacker source IP | `45.133.1.x` | `grep 'Accepted password' /var/log/auth.log` |
| Malware path | `/dev/shm/.update` | timeline: `find / -newermt ...` / `.bash_history` |
| Malware SHA-256 | `sha256sum /dev/shm/.update` | evidence hashing |
| C2 server IP | `185.220.101.x` | `strings /dev/shm/.update` (`C2_HOST`) |
| Backdoor account | `sysupdate` (uid 0) | `awk -F: '$3==0' /etc/passwd` |
| Persistence | `/etc/cron.d/sysupdate` | cron review |

## 4. Detailed findings

### F-1 — Initial access: SSH brute force → root · Critical
The attacker brute-forced the root SSH password (many `Failed password` lines from one IP, then an `Accepted
password` from the same IP). **Remediation:** key-only SSH, disable root login, MFA, fail2ban, and alert on
"many failures then a success" (the Lab 04 SIEM rule, ATT&CK **T1110**).

### F-2 — Malware dropped in `/dev/shm` · Critical
A Python reverse shell at `/dev/shm/.update` beacons to a C2 and drops to a shell. Static analysis (`strings`)
revealed the `C2_HOST` IP and a base64 `CFG` value (decoded with `base64 -d`). Its SHA-256 is the key IOC.
**Remediation:** kill the process and delete the file; block the C2 IP; hunt the hash fleet-wide.

### F-3 — Persistence: backdoor account + cron · Critical
Two independent footholds: a hidden **uid-0 account `sysupdate`** in `/etc/passwd` (root-equivalent), and a
**root cron** (`/etc/cron.d/sysupdate`) that relaunches the malware every minute. **Remediation:** remove the
account and the cron; audit all uid-0 accounts and cron entries. Maps to ATT&CK **T1136 (Create Account)** and
**T1053 (Scheduled Task)**.

## 5. Containment & eradication
1. **Isolate** the host from the network.
2. **Kill** the malware process and **delete** `/dev/shm/.update`.
3. **Remove** the `sysupdate` account and `/etc/cron.d/sysupdate`.
4. **Rotate all credentials** on the host (assume compromised).
5. **Block** the attacker IP and the C2 IP; hunt the malware hash across the fleet.
6. Rebuild from known-good if integrity can't be assured.

## 6. Lessons learned
- **Deleting the malware is not enough.** The attacker had two separate persistence mechanisms — containment
  means finding *every* foothold, not the first one.
- **Order of volatility is real.** The malware lived in `/dev/shm` (memory-backed, gone on reboot) — collect
  volatile evidence first, or you lose it.
- **Static analysis beats running it.** `strings` + `base64 -d` pulled the C2 and payload out safely, with no
  risk of detonating the sample.

> **YOUR NOTES:** which of your other labs would *detect* this intrusion in real time, and how? (Tie it to the
> Lab 04 SIEM brute-force rule and the Lab 05 threat hunt.)
