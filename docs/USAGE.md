# Usage Reference

## Table of Contents

- [Command Syntax](#command-syntax)
- [Arguments](#arguments)
- [Execution Modes](#execution-modes)
- [Examples](#examples)
- [Exit Codes](#exit-codes)
- [Troubleshooting](#troubleshooting)

---

## Command Syntax

```bash
python3 ssh_detector.py [OPTIONS]
```

No positional arguments are required. All configuration is passed via flags.

---

## Arguments

### `--log-file`

| | |
|---|---|
| **Type** | `str` (filesystem path) |
| **Default** | `/var/log/auth.log` |
| **Description** | Path to the SSH authentication log file to monitor. Accepts absolute or relative paths. |

The file must be readable by the executing user. On most Linux distributions, `/var/log/auth.log` requires root privileges.

---

### `--threshold`

| | |
|---|---|
| **Type** | `int` |
| **Default** | `5` |
| **Description** | Number of failed authentication attempts from a single IP within the sliding window that triggers a blocking action. |

Tuning guidance: lower values (3–5) are more aggressive and catch slow brute-force attempts; higher values (10–20) reduce false positives on legitimate users who mistype passwords.

---

### `--window`

| | |
|---|---|
| **Type** | `int` (minutes) |
| **Default** | `10` |
| **Description** | Duration of the sliding window in minutes. Attempts older than this value are evicted from the per-IP counter. |

A window of 10 minutes means an IP must reach the threshold within any 10-minute span to be blocked. Extending the window catches distributed or slow attacks; shortening it reduces memory usage and responds faster to bursts.

---

### `--dry-run`

| | |
|---|---|
| **Type** | boolean flag |
| **Default** | `false` |
| **Description** | When set, the detector performs all detection logic but does not execute any firewall commands. Blocking actions are logged as `BLOCKED_DRYRUN`. |

Recommended for:
- Testing threshold tuning on synthetic logs
- Training and demonstrations
- Auditing what *would* be blocked without affecting connectivity

---

### `--whitelist`

| | |
|---|---|
| **Type** | `str` (comma-separated IPv4 addresses) |
| **Default** | `127.0.0.1` |
| **Description** | Comma-separated list of IP addresses that are exempt from detection and blocking. |

Always include:
- `127.0.0.1` and `::1` (localhost)
- Your own admin IP or VPN egress IP
- Monitoring / SIEM collector IPs that may authenticate frequently

---

### `--output`

| | |
|---|---|
| **Type** | `str` (filesystem path) |
| **Default** | `blocked_ips.log` |
| **Description** | Path to the report file where every blocking action is recorded with timestamp, IP, and attempt count. |

The file is opened in append mode (`a`). Each run adds to the existing log. Rotate or truncate manually if the file grows large.

---

### `--static`

| | |
|---|---|
| **Type** | boolean flag |
| **Default** | `false` |
| **Description** | When set, the detector reads the entire file once and exits (batch mode). Without this flag, the detector enters real-time tailing mode and continues until interrupted. |

---

## Execution Modes

### Mode 1: Static Analysis (Batch)

Reads the entire log file, processes every line, prints a summary, and exits.

```bash
python3 ssh_detector.py --log-file /var/log/auth.log --static
```

Use cases: incident triage, threshold tuning, log forensics, report generation.

### Mode 2: Real-Time Tailing

Seeks to the end of the file, then polls for new lines indefinitely. Processes each new line as it arrives.

```bash
sudo python3 ssh_detector.py --log-file /var/log/auth.log
```

Use cases: continuous monitoring, honeypot protection, live attack response.

Terminate with `Ctrl+C`. The detector catches `KeyboardInterrupt` and prints a final summary before exiting cleanly.

---

## Examples

### Simulation with Synthetic Logs

```bash
python3 generate_fake_logs.py -n 500 -o fake_auth.log
python3 ssh_detector.py \
  --log-file fake_auth.log \
  --dry-run \
  --threshold 3 \
  --static \
  --output simulation_report.log
```

Result: all detection logic runs, no firewall rules are created, and blocked IPs are reported in `simulation_report.log`.

### Production Deployment with Conservative Threshold

```bash
sudo python3 ssh_detector.py \
  --log-file /var/log/auth.log \
  --threshold 10 \
  --window 15 \
  --whitelist "127.0.0.1,10.0.0.5,203.0.113.10" \
  --output /var/log/ssh_detector_blocks.log
```

Result: 10 failed attempts in 15 minutes triggers a block. Trusted IPs are protected. Actions are logged to `/var/log/ssh_detector_blocks.log`.

### Aggressive Protection on a Honeypot

```bash
sudo python3 ssh_detector.py \
  --log-file /var/log/auth.log \
  --threshold 2 \
  --window 5 \
  --output /var/log/honeypot_blocks.log
```

Result: any IP with 2 failed attempts within 5 minutes is immediately blocked. Suitable for intentionally exposed SSH honeypots where no legitimate traffic is expected.

### Analyzing Archived Logs with Custom Output

```bash
python3 ssh_detector.py \
  --log-file /backups/auth.log.2024-06-01 \
  --threshold 5 \
  --window 10 \
  --static \
  --output /reports/june-01-analysis.log
```

Result: historical log is batch-analyzed; a report of all IPs that would have been blocked is generated.

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success (static analysis completed or tailing interrupted cleanly) |
| `1` | Fatal error (log file not found, permission denied, etc.) |

---

## Troubleshooting

### "Fichier introuvable : /var/log/auth.log"

Some distributions use `journald` instead of `rsyslog`. Check:
```bash
ls -la /var/log/auth.log
ls -la /var/log/secure        # RHEL/CentOS/Fedora
journalctl -u sshd --since today  # systemd journal
```

If `auth.log` does not exist, redirect journal output to a file:
```bash
journalctl -u sshd -f > /tmp/ssh_live.log &
python3 ssh_detector.py --log-file /tmp/ssh_live.log
```

### "Ni iptables ni ufw ne sont disponibles"

The tool requires a firewall backend. Install one:
```bash
# Debian/Ubuntu
sudo apt install iptables

# Or
sudo apt install ufw
```

### Self-Lockout (Blocked Your Own IP)

If you accidentally block your own IP, remove the rule manually:
```bash
sudo iptables -L -n --line-numbers   # Find the rule number
sudo iptables -D INPUT <rule-number> # Delete by number

# Or delete by IP
sudo iptables -D INPUT -s <YOUR_IP> -j DROP
```

Prevention: always pass your IP in `--whitelist` before running without `--dry-run`.
