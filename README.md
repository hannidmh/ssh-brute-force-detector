# SSH Brute Force Detector

Real-time SSH authentication log analyzer with automated firewall response. Detects brute-force attack patterns and applies dynamic IP blocking via `iptables` or `ufw`.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Detection Engine](#detection-engine)
- [Response Actions](#response-actions)
- [Logging & Alerting](#logging--alerting)
- [Security Considerations](#security-considerations)
- [Project Structure](#project-structure)
- [License](#license)

---

## Overview

**SSH Brute Force Detector** is a lightweight Python-based detection and response tool designed for Linux environments. It monitors SSH authentication logs (`/var/log/auth.log` or systemd journal), detects brute-force patterns using a sliding temporal window, and executes automated firewall blocking via `iptables` or `ufw`.

### Key Features

| Feature | Description |
|---------|-------------|
| Real-time log tailing | Monitors log files continuously with `tail -f` semantics |
| Sliding window detection | Configurable threshold and time window for attack detection |
| Dual firewall backends | Supports `iptables` (primary) and `ufw` (fallback) |
| IP whitelisting | Prevents blocking of trusted IPs (localhost, admin stations, etc.) |
| Dry-run mode | Simulation mode for testing and tuning without firewall modifications |
| Action logging | Timestamps every detection and blocking event to a report file |
| Pure Python | No external dependencies beyond the standard library |

### Use Cases

- **SOC Analyst training**: Understands the detect → analyze → respond pipeline
- **Honeypot monitoring**: Protects SSH honeypots with automated response
- **Small server hardening**: Lightweight alternative to fail2ban for single-machine setups
- **Detection engineering**: Template for custom log-based detection rules

---

## Architecture

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│   Log Source    │────▶│  Detection      │────▶│  Response       │
│  (/var/log/...) │     │  Engine         │     │  Action         │
└─────────────────┘     └─────────────────┘     └─────────────────┘
                               │                         │
                               ▼                         ▼
                        ┌─────────────┐          ┌─────────────┐
                        │  Attempt    │          │  Firewall   │
                        │  Registry   │          │  Backend    │
                        │  (memory)   │          │ (iptables)  │
                        └─────────────┘          └─────────────┘
                               │                         │
                               ▼                         ▼
                        ┌─────────────┐          ┌─────────────┐
                        │  Whitelist  │          │  Report     │
                        │  Filter     │          │  File       │
                        └─────────────┘          └─────────────┘
```

For a detailed breakdown of the data flow, component responsibilities, and design decisions, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Installation

### Prerequisites

- Python 3.8 or higher
- Linux with `iptables` or `ufw` installed (for real blocking mode)
- Read access to `/var/log/auth.log` (or equivalent)
- `sudo` privileges (for firewall rule modifications)

### Clone & Setup

```bash
git clone <repository-url>
cd ssh-brute-force-detector
```

No external dependencies are required. The tool uses only the Python standard library.

---

## Usage

### Quick Start (Simulation Mode)

Generate synthetic logs and run the detector in dry-run mode:

```bash
python3 generate_fake_logs.py -n 200
python3 ssh_detector.py --log-file fake_auth.log --dry-run --threshold 3 --static
```

### Production Deployment

```bash
sudo python3 ssh_detector.py \
  --log-file /var/log/auth.log \
  --threshold 5 \
  --window 10 \
  --whitelist "127.0.0.1,10.0.0.5" \
  --output /var/log/ssh_detector_alerts.log
```

For the full command reference and examples, see [`docs/USAGE.md`](docs/USAGE.md).

---

## Configuration

All behavior is controlled via command-line arguments. No configuration file is required.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `--log-file` | `/var/log/auth.log` | Path to the SSH authentication log |
| `--threshold` | `5` | Failed attempts before triggering a block |
| `--window` | `10` | Time window in minutes for the attempt counter |
| `--dry-run` | `false` | Simulation mode; no firewall rules are applied |
| `--whitelist` | `127.0.0.1` | Comma-separated list of IPs to never block |
| `--output` | `blocked_ips.log` | Path to the action report file |
| `--static` | `false` | Batch analysis mode (one pass) instead of real-time tailing |

For detailed configuration guidance and tuning recommendations, see [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).

---

## Detection Engine

### Log Parsing

The parser extracts three pieces of information from each log line:

1. **Timestamp** — Standard syslog format (`MMM DD HH:MM:SS`)
2. **IP address** — Source IPv4 from `Failed password` or `Invalid user` events
3. **Event type** — `Failed password` (wrong credentials) or `Invalid user` (nonexistent account)

### Sliding Window Algorithm

For each IP address, the engine maintains a list of timestamps within the configured time window. On each new event:

1. Evict timestamps older than `window` minutes
2. Append the current event timestamp
3. Compare the count against `threshold`
4. If `count >= threshold` and IP is not whitelisted, trigger the response action

### Supported Log Formats

- **rsyslog** (`/var/log/auth.log`): `Jun 18 14:10:38 server sshd[21445]: Failed password for ubuntu from 10.0.0.12 port 62527 ssh2`
- **systemd journal** (via `--log-file` redirection): supported indirectly via `journalctl` output redirection

---

## Response Actions

### Blocking Sequence

When an IP exceeds the detection threshold:

1. **Whitelist check** — If the IP is in the whitelist, the action is skipped
2. **Deduplication** — If the IP is already in the blocked set, no duplicate action is taken
3. **Firewall attempt** — `iptables -A INPUT -s <IP> -j DROP`
4. **Fallback** — If `iptables` is unavailable, falls back to `ufw deny from <IP>`
5. **Logging** — The event is written to the report file with timestamp, IP, and attempt count

### Reversing a Block

If a legitimate IP is accidentally blocked, remove the rule manually:

```bash
sudo iptables -D INPUT -s <IP> -j DROP
# or
sudo ufw delete deny from <IP>
```

---

## Logging & Alerting

### Report File Format

Each line in the report file follows this schema:

```
<ISO-8601-timestamp> | <action> | <IP> | tentatives=<count>
```

Example:
```
2026-06-18T14:24:34.876126 | BLOCKED_DRYRUN | 10.0.0.12 | tentatives=3
```

### Action Types

| Action | Description |
|--------|-------------|
| `BLOCKED_IPTABLES` | IP blocked via `iptables` |
| `BLOCKED_UFW` | IP blocked via `ufw` (iptables fallback) |
| `BLOCKED_DRYRUN` | Would have been blocked (dry-run mode) |

---

## Security Considerations

- **Always use `--dry-run` first** when tuning thresholds or testing new environments.
- **Whitelist critical IPs** before production deployment to prevent self-lockout.
- **Run with least privilege** where possible; `sudo` is only required for firewall modification.
- **This tool is not a replacement for `fail2ban`** — it is a lightweight, educational detection engine suitable for learning SOC workflows and small deployments.

---

## Project Structure

```
ssh-brute-force-detector/
├── ssh_detector.py          # Main detection engine
├── generate_fake_logs.py    # Log generator for testing
├── requirements.txt         # (empty; stdlib only)
├── README.md                # Project overview
└── docs/
    ├── ARCHITECTURE.md      # Detailed architecture & data flow
    ├── USAGE.md             # Command reference & examples
    └── CONFIGURATION.md     # Parameter tuning guide
```

---


