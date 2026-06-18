# Architecture

## Table of Contents

- [System Overview](#system-overview)
- [Component Diagram](#component-diagram)
- [Data Flow](#data-flow)
- [Class Design](#class-design)
- [Detection Algorithm](#detection-algorithm)
- [Response Pipeline](#response-pipeline)
- [Error Handling](#error-handling)
- [Design Decisions](#design-decisions)

---

## System Overview

The SSH Brute Force Detector is a single-process Python application that implements a simplified SOC detection-and-response pipeline. It operates in two modes:

| Mode | Use Case | Data Source |
|------|----------|-------------|
| **Static** | Forensic batch analysis, log triage, threshold tuning | Historical log file |
| **Real-time** | Continuous monitoring, live attack response | Active log file (`tail -f` semantics) |

The system is intentionally lightweight — no external dependencies, no database, no daemonization. It demonstrates core SOC concepts: log ingestion, pattern detection, automated response, and audit logging.

---

## Component Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                    SSH Brute Force Detector                   │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐ │
│  │ Log Parser   │───▶│ Detection    │───▶│ Response     │ │
│  │              │    │ Engine       │    │ Handler      │ │
│  └──────────────┘    └──────────────┘    └──────────────┘ │
│         │                    │                    │          │
│         ▼                    ▼                    ▼          │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐ │
│  │ Regex        │    │ Attempt      │    │ Firewall     │ │
│  │ Extractors   │    │ Registry     │    │ Backend      │ │
│  └──────────────┘    └──────────────┘    └──────────────┘ │
│                             │                    │          │
│                             ▼                    ▼          │
│                      ┌──────────────┐    ┌──────────────┐    │
│                      │ Whitelist  │    │ Report       │    │
│                      │ Filter     │    │ Logger       │    │
│                      └──────────────┘    └──────────────┘    │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

---

## Data Flow

### 1. Log Ingestion

```
Log File (text)
    │
    ▼
[ Log Parser ]
    │
    ├── Regex: timestamp (MMM DD HH:MM:SS)
    ├── Regex: IP address (IPv4 dotted-decimal)
    └── Regex: event type (Failed password / Invalid user)
    │
    ▼
Parsed Event ──▶ {timestamp: datetime, ip: str, raw_line: str}
```

### 2. Detection

```
Parsed Event
    │
    ▼
[ Whitelist Filter ] ──▶ skip if IP in whitelist
    │
    ▼
[ Attempt Registry ]
    │
    ├── Evict timestamps older than window
    ├── Append current timestamp for this IP
    └── Return count of active attempts
    │
    ▼
[ Threshold Comparator ] ──▶ count >= threshold ? trigger : continue
```

### 3. Response

```
Trigger Signal
    │
    ▼
[ Deduplication Check ] ──▶ skip if IP already in blocked set
    │
    ▼
[ Firewall Backend ]
    │
    ├── Primary: iptables -A INPUT -s <IP> -j DROP
    └── Fallback: ufw deny from <IP>
    │
    ▼
[ Report Logger ] ──▶ write timestamped action to file
```

---

## Class Design

### `SSHBruteForceDetector`

Core class encapsulating the entire pipeline.

#### Attributes

| Attribute | Type | Description |
|-----------|------|-------------|
| `log_file` | `Path` | Source log file path |
| `threshold` | `int` | Maximum attempts before block |
| `window` | `timedelta` | Sliding window duration |
| `dry_run` | `bool` | Simulation flag |
| `whitelist` | `set[str]` | IPs exempt from blocking |
| `blocked` | `set[str]` | IPs already processed (deduplication) |
| `attempts` | `dict[str, list[datetime]]` | Per-IP attempt timestamps |
| `output_file` | `str` | Report file path |

#### Methods

| Method | Responsibility |
|--------|---------------|
| `parse_timestamp(line)` | Extracts `datetime` from syslog prefix using `strptime` with year inference |
| `extract_ip(line)` | Applies regex patterns to find source IPv4 in failed-auth events |
| `add_attempt(ip, timestamp)` | Maintains the sliding window registry; returns active count |
| `should_block(ip, count)` | Evaluates threshold, whitelist, and deduplication |
| `block_ip(ip)` | Executes firewall commands via `subprocess`; logs outcome |
| `log_action(ip, action)` | Persists action record to report file |
| `process_line(line)` | Orchestrates parse → detect → respond for a single log line |
| `run_static()` | Batch mode: reads entire file once |
| `run_tail()` | Real-time mode: seeks to EOF, polls for new lines |
| `print_summary()` | Emits formatted statistics to stdout |

---

## Detection Algorithm

### Sliding Window Logic

```python
def add_attempt(self, ip, timestamp):
    cutoff = timestamp - self.window
    self.attempts[ip] = [t for t in self.attempts[ip] if t > cutoff]
    self.attempts[ip].append(timestamp)
    return len(self.attempts[ip])
```

**Time Complexity**: `O(n)` per IP where `n` is the number of attempts in the window. In practice, `n` is bounded by `threshold` + a small buffer.

**Space Complexity**: `O(m × n)` where `m` is the number of unique IPs observed and `n` is the average attempts per IP within the window.

### Why a Sliding Window?

- **Fixed buckets** (e.g., "per hour") would miss bursts that straddle bucket boundaries.
- **Sliding window** captures every burst regardless of alignment, at the cost of slightly higher CPU per event.
- For a SOC tool with moderate log volume, this is the correct trade-off.

---

## Response Pipeline

### Blocking Order of Operations

1. **Check `blocked` set** — prevents duplicate firewall rules and redundant logging
2. **Check `whitelist`** — protects localhost, admin IPs, monitoring stations
3. **Attempt `iptables`** — `subprocess.run(['iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'])`
4. **Catch `FileNotFoundError`** — `iptables` not installed; try `ufw`
5. **Attempt `ufw`** — `subprocess.run(['ufw', 'deny', 'from', ip])`
6. **Log the action** — write to report file regardless of success/failure

### Dry-Run Mode

When `dry_run=True`, the pipeline skips steps 3–5 and logs `BLOCKED_DRYRUN` instead. This allows:
- Threshold tuning without side effects
- Testing on synthetic or archived logs
- Demonstrating detection behavior in training environments

---

## Error Handling

| Error Scenario | Handling Strategy |
|----------------|-------------------|
| Log file does not exist | Exit with code 1 and error message |
| Permission denied on log file | Propagate `PermissionError` to caller |
| `iptables` not found | Catch `FileNotFoundError`, fall back to `ufw` |
| `ufw` not found | Log error, skip blocking for this IP |
| Malformed log line | Skip silently (no IP or timestamp extracted) |
| Future-dated timestamp | Adjust year backward by 1 (handles year rollover in syslog) |
| `KeyboardInterrupt` (Ctrl+C) | Graceful shutdown with summary print |

---

## Design Decisions

### Pure Standard Library

No external packages (no `requests`, no `pandas`, no `watchdog`). This ensures the tool runs on any Python 3.8+ installation without `pip install`, which is critical for incident-response scenarios where network access may be restricted.

### Regex-Based Parsing

Chosen over structured log parsers (e.g., `python-systemd` for journald) because:
- `auth.log` is plain text on most distributions
- Regex is portable across rsyslog, syslog-ng, and systemd-journal output redirection
- Zero dependencies

### In-Memory Registry

Attempt data is stored in a `defaultdict(list)` in RAM. No persistence layer means:
- **Pro**: Zero setup, zero disk I/O per event, instant startup
- **Con**: State is lost on restart; a persistent attacker could evade by waiting out a restart

For production hardening, a future iteration could persist the registry to SQLite or a shared memory store.

### Subprocess for Firewall

Python does not provide a native `iptables` binding in the standard library. `subprocess.run` is the standard, safe approach. Commands are hardcoded (no user-controlled shell injection) and run with `capture_output=True` to prevent stdout pollution.
