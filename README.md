# root-monitor

[English](README.md) | [中文](README.zh-CN.md)

Lightweight Linux server security monitor — detects brute force attacks, hidden processes, rootkits, and suspicious changes in real time.

## Why

This script was born after a real security incident: an attacker brute-forced a test account, deployed an AWS key scanner (`http_grabber`) with 501 hidden processes, and evaded detection for 9 days. Traditional tools missed it because the processes hid from `ps` (rootkit behavior).

## What it checks

| # | Check | Alert Threshold |
|---|-------|----------------|
| 1 | SSH brute force | >10 failed logins/hour |
| 2 | SSH password login | Any password login detected |
| 3 | New login IPs | IP not seen before |
| 4 | root authorized_keys | File changed or created |
| 5 | hermes authorized_keys | File changed |
| 6 | Known malware processes | http_grabber, xmrig, minerd, etc. |
| 7 | Hidden processes | pgrep sees it but ps doesn't (rootkit) |
| 8 | High CPU processes | >80% CPU (excluding known apps) |
| 9 | Suspicious files in /tmp | Executables, grabber/miner binaries |
| 10 | sudo/docker group changes | Members added or removed |
| 11 | SSH config changes | password/permitrootlogin changed |
| 12 | New shell users | Users with /bin/bash or /bin/sh |
| 13 | Crontab changes | root or system crontab modified |

## Install

```bash
# Copy to your server
scp root_monitor.sh user@server:~/scripts/

# Make executable
chmod +x ~/scripts/root_monitor.sh

# Test run
bash ~/scripts/root_monitor.sh
```

## Usage

```bash
# Manual check (shows result)
bash root_monitor.sh

# Silent mode (output only on alerts)
bash root_monitor.sh --quiet

# Log to file
bash root_monitor.sh --log

# Combine: silent + log (for cron)
bash root_monitor.sh --quiet --log
```

## Cron setup

```bash
# Edit crontab
crontab -e

# Add: run every 10 minutes, silent, log alerts
*/10 * * * * /home/hermes/scripts/root_monitor.sh --quiet --log
```

## Output examples

**Clean:**
```
✅ [2026-06-12 05:23:41] 安全检查通过，未发现异常
```

**Alert:**
```
🚨 [2026-06-12 05:19:26] 安全监控告警
================================
⚠️ SSH 暴力破解: 最近1小时 156 次失败登录
⚠️ 发现隐藏进程: http_grabber (pgrep: 501, ps: 0) — 可能有 rootkit!
⚠️ root authorized_keys 已变更!
```

## How it works

- Uses **state files** (`.state/`) to track changes between runs
- First run establishes baselines, subsequent runs detect changes
- No dependencies — pure bash, works on any Linux with `journalctl`
- No root required for most checks (uses `sudo` only for root-owned files)

## Limitations

- Requires `journalctl` for SSH log analysis (systemd-based distros)
- State files are local — attacker with root can tamper them
- Not a replacement for full IDS/IPS (Snort, Suricata)
- Does not block attacks — only detects and alerts

## License

MIT
