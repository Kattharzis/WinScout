# 🛡️ WinScout — Windows Security Scanner

> A Python-powered CLI tool that analyzes Windows security configurations using PowerShell, identifies threats and vulnerabilities, and generates a risk score.

---

## 📋 Features

| Module | What it checks |
|---|---|
| **Users & Privileges** | Guest account, admin group size, password policy, stale accounts, auto-login |
| **Firewall & Ports** | Firewall profile status, dangerous open ports (RDP, SMB, Telnet...), RDP NLA |
| **Services & Processes** | Known malicious processes, suspicious services, non-standard service paths, malicious scheduled tasks |

### 🎯 Scoring System

Each finding is weighted by severity. The final score deducts points from 100:

| Severity | Deduction | Example |
|---|---|---|
| 🔴 CRITICAL | -20 pts | Telnet running, AutoLogon enabled |
| 🟠 HIGH | -10 pts | SMB port open, weak password policy |
| 🟡 MEDIUM | -5 pts | Excessive admins, Print Spooler |
| 🔵 LOW | -2 pts | Stale accounts, too many open ports |
| ℹ️ INFO | 0 pts | Informational only |

Final scores map to: **SECURE → LOW RISK → MODERATE → HIGH RISK → CRITICAL**

---

## ⚙️ Requirements

- **OS:** Windows 10/11 or Windows Server 2016+
- **Python:** 3.9+
- **PowerShell:** 5.1+ (pre-installed on modern Windows)
- **Privileges:** Run as Administrator for full results

---

## 🚀 Usage

```bash
# Full scan (all modules)
python main.py

# Single module
python main.py --scan users
python main.py --scan firewall
python main.py --scan processes

# Verbose mode (shows details for each finding)
python main.py --verbose

# No color (for piping to files)
python main.py --no-color > report.txt
```

### Example Output

```
╔══════════════════════════════════════════════════╗
║        WinScout - Windows Security Scanner       ║
║           Threat & Vulnerability Analyzer        ║
╚══════════════════════════════════════════════════╝
  Host     : DESKTOP-ABC123
  OS       : Windows 10 22H2

  ┌─ USERS & PRIVILEGES ──────────────────────────
  │  🔴  [HIGH    ]  Guest account is enabled
  │  🟡  [MEDIUM  ]  Excessive admin accounts (3 in Administrators)

  ┌─ FIREWALL & OPEN PORTS ───────────────────────
  │  💀  [CRITICAL]  Dangerous port open: 445/SMB
  │  🔴  [HIGH    ]  Dangerous port open: 3389/RDP

  ┌─ SERVICES & PROCESSES ────────────────────────
  │  ✅  No issues found.

╔══════════════════════════════════════════════════╗
║                  SCAN RESULTS                    ║
╠══════════════════════════════════════════════════╣
║  Users & Privileges           75/100  C:0 H:1   ║
║  Firewall & Open Ports        70/100  C:1 H:1   ║
║  Services & Processes        100/100  C:0 H:0   ║
╠══════════════════════════════════════════════════╣
║  OVERALL SCORE                68/100  [ LOW RISK ] ║
╚══════════════════════════════════════════════════╝

  🔵  Low risk. Review the findings above and address HIGH items.
```

---

## 📁 Project Structure

```
winscout/
├── main.py                  # Entry point & CLI argument parsing
├── core/
│   ├── engine.py            # Orchestrates scan modules
│   ├── display.py           # Terminal output, colors, reports
│   └── scorer.py            # Risk scoring logic
├── scanners/
│   ├── users.py             # Users & privileges checks
│   ├── firewall.py          # Firewall & open ports checks
│   └── processes.py         # Services & processes checks
└── utils/
    └── ps_runner.py         # Safe PowerShell subprocess wrapper
```

---

## 🗺️ Roadmap

- [ ] HTML report export
- [ ] JSON output for integration with other tools
- [ ] Windows Defender / AV status check
- [ ] Registry persistence check (Run keys)
- [ ] Network shares audit
- [ ] Web dashboard (future)

---

## ⚠️ Disclaimer

This tool is intended for **authorized security assessments only**. Only run it on systems you own or have explicit permission to scan. The author is not responsible for misuse.

---

## 📄 License

MIT License — feel free to use, modify, and contribute.
