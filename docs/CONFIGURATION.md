# Configuration Guide

## Table of Contents

- [Parameter Reference](#parameter-reference)
- [Threshold Tuning](#threshold-tuning)
- [Window Sizing](#window-sizing)
- [Whitelist Strategy](#whitelist-strategy)
- [Environment-Specific Recommendations](#environment-specific-recommendations)
- [Performance Considerations](#performance-considerations)

---

## Parameter Reference

| Parameter | CLI Flag | Type | Default | Range | Notes |
|-----------|----------|------|---------|-------|-------|
| Log file path | `--log-file` | path | `/var/log/auth.log` | any readable file | Must exist and be readable |
| Attempt threshold | `--threshold` | integer | `5` | `1 – 100` | Lower = more aggressive |
| Time window | `--window` | integer (minutes) | `10` | `1 – 1440` | Longer = catches slow attacks |
| Dry-run mode | `--dry-run` | boolean | `false` | — | Disables firewall execution |
| Whitelist | `--whitelist` | comma-separated IPs | `127.0.0.1` | valid IPv4 | Never blocks these IPs |
| Report file | `--output` | path | `blocked_ips.log` | any writable path | Append mode |
| Static mode | `--static` | boolean | `false` | — | Batch vs. real-time |

---

## Threshold Tuning

The threshold is the primary sensitivity control.

### Aggressive Profile (Honeypot / High-Security)

```bash
--threshold 2 --window 5
```
- Blocks on the 2nd failed attempt within 5 minutes
- Assumes no legitimate traffic
- High false-positive rate if real users exist

### Balanced Profile (General Server)

```bash
--threshold 5 --window 10
```
- Default configuration
- Tolerates a few typos or password manager retries
- Catches automated brute-force tools

### Conservative Profile (Corporate / Multi-User)

```bash
--threshold 15 --window 20
```
- Allows for shared workstations, password resets, mobile clients
- Only catches sustained, high-volume attacks
- Requires manual review of near-threshold activity

### Tuning Methodology

1. Run in `--dry-run` mode for 24–48 hours
2. Collect the dry-run report
3. Count how many legitimate IPs would have been blocked at each threshold
4. Select the highest threshold that still blocks all confirmed attack IPs

---

## Window Sizing

The window defines the "memory" of the detection engine.

| Window | Behavior | Best For |
|--------|----------|----------|
| 1–5 min | Burst detection | Fast credential stuffing, botnets |
| 10–15 min | Balanced | Default; most brute-force tools |
| 30–60 min | Slow attack detection | Distributed attacks, password spraying |
| 60+ min | Long-term monitoring | Threat intelligence correlation |

**Trade-off**: Longer windows increase memory usage and may retain stale data; shorter windows may miss slow, distributed attacks.

---

## Whitelist Strategy

The whitelist is a safety-critical parameter. An incorrect whitelist can result in self-lockout or failure to protect against lateral movement.

### Mandatory Entries

| IP | Reason |
|----|--------|
| `127.0.0.1` | Localhost loopback; never legitimate to block |
| `::1` | IPv6 localhost; tool currently handles IPv4 only, but future-proof |
| Admin VPN egress | Your own remote access IP |
| Monitoring collectors | SIEM agents, Nagios, Zabbix that SSH in for checks |

### Dynamic Whitelist (Advanced)

For environments with rotating admin IPs, the whitelist can be generated dynamically before launch:

```bash
MY_IP=$(curl -s https://api.ipify.org)
python3 ssh_detector.py \
  --whitelist "127.0.0.1,$MY_IP,10.0.0.5" \
  ...
```

---

## Environment-Specific Recommendations

### Personal VPS / Cloud Instance (1–5 users)

```bash
sudo python3 ssh_detector.py \
  --threshold 3 \
  --window 5 \
  --whitelist "127.0.0.1,<YOUR_HOME_IP>" \
  --output /var/log/ssh_detector.log
```

Rationale: small user base, low tolerance for attacks, easy to whitelist your own IP.

### Corporate Server (LDAP / Active Directory backend)

```bash
sudo python3 ssh_detector.py \
  --threshold 10 \
  --window 15 \
  --whitelist "127.0.0.1,10.0.0.0/8" \
  --output /var/log/soc/ssh_blocks.log
```

Rationale: corporate users may trigger failures via mobile devices, VPN reconnections, or password resets. Internal IP ranges (`10.0.0.0/8`) should generally be whitelisted — lateral movement should be detected by other tools (EDR, NDR), not SSH log analysis.

### SSH Honeypot (Cowrie, Kippo, etc.)

```bash
sudo python3 ssh_detector.py \
  --threshold 1 \
  --window 1 \
  --output /var/log/honeypot_blocks.log
```

Rationale: no legitimate traffic exists. Every connection is suspicious. Immediate blocking preserves the honeypot for analysis while preventing abuse.

---

## Performance Considerations

### Memory

Memory usage is proportional to the number of unique IPs observed within the active window. In practice:
- Single server under moderate attack: ~1–5 MB
- High-volume honeypot: ~10–50 MB
- Enterprise with thousands of concurrent IPs: scale to a dedicated process or database-backed registry

### CPU

Per-event cost is dominated by regex matching and list eviction. On a modern CPU:
- ~10,000 events/second in static mode
- Real-time mode is I/O bound (disk read), not CPU bound

### Disk I/O

- Log file reading: sequential, buffered by OS
- Report file writing: append-only, minimal overhead
- No random I/O or database transactions

### Scaling Beyond Single-Process

For high-volume environments, consider:
- Replacing the in-memory `defaultdict(list)` with Redis or SQLite for persistence
- Shipping logs to a centralized SIEM (Splunk, ELK, Wazuh) instead of local tailing
- Using `fail2ban` or a commercial IDS for production-grade deployment

This tool is designed for **learning, prototyping, and lightweight protection** — not as a replacement for enterprise-grade detection infrastructure.
