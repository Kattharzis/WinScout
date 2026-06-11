"""
scanners/processes.py - Scans running services and processes for threats
"""

from utils.ps_runner import run_ps, run_ps_json
import json

# Services that are suspicious or commonly exploited
SUSPICIOUS_SERVICES = {
    "RemoteRegistry":  ("MEDIUM",   "Allows remote registry editing — common persistence vector."),
    "TlntSvr":         ("CRITICAL", "Telnet Server — plain text remote access."),
    "FTPSVC":          ("HIGH",     "FTP service — transmits credentials in plain text."),
    "Spooler":         ("MEDIUM",   "Print Spooler has multiple known RCE vulnerabilities (PrintNightmare)."),
    "WinRM":           ("MEDIUM",   "Windows Remote Management — ensure it's intentionally enabled."),
    "SNMP":            ("MEDIUM",   "SNMP can leak system info if community strings are weak."),
    "Schedule":        ("LOW",      "Task Scheduler — verify no malicious scheduled tasks exist."),
    "XblGameSave":     ("LOW",      "Xbox Game Save — unnecessary on servers/workstations."),
}

# Known malicious or RAT process name fragments (lowercase)
SUSPICIOUS_PROCESS_NAMES = [
    "mimikatz", "meterpreter", "cobalt", "netcat", "nc.exe",
    "pwdump", "procdump", "lazagne", "wce.exe", "gsecdump",
    "psexec", "remcos", "njrat", "darkcomet", "xtreme",
]


class ProcessScanner:
    def __init__(self, verbose=False):
        self.verbose = verbose

    def run(self) -> list:
        findings = []
        findings += self._check_suspicious_services()
        findings += self._check_suspicious_processes()
        findings += self._check_unsigned_services()
        findings += self._check_scheduled_tasks()
        return findings

    # ─── Checks ───────────────────────────────────────────────────

    def _check_suspicious_services(self) -> list:
        result = run_ps(
            "Get-Service | Where-Object {$_.Status -eq 'Running'} | "
            "Select-Object Name, DisplayName | ConvertTo-Json"
        )
        findings = []
        if not result["success"] or not result["stdout"]:
            return findings

        try:
            services = json.loads(result["stdout"])
            if isinstance(services, dict):
                services = [services]

            running_names = {s.get("Name", "") for s in services}

            for svc_name, (severity, reason) in SUSPICIOUS_SERVICES.items():
                if svc_name in running_names:
                    findings.append({
                        "title":    f"Suspicious service running: {svc_name}",
                        "severity": severity,
                        "detail":   [reason,
                                     f"Recommendation: Verify if '{svc_name}' is intentionally running. Disable if not needed."]
                    })
        except Exception:
            pass
        return findings

    def _check_suspicious_processes(self) -> list:
        result = run_ps(
            "Get-Process | Select-Object Name, Id, Path | ConvertTo-Json -Depth 2"
        )
        findings = []
        if not result["success"] or not result["stdout"]:
            return findings

        try:
            processes = json.loads(result["stdout"])
            if isinstance(processes, dict):
                processes = [processes]

            for proc in processes:
                name = proc.get("Name", "").lower()
                for keyword in SUSPICIOUS_PROCESS_NAMES:
                    if keyword in name:
                        findings.append({
                            "title":    f"Known malicious process detected: {proc.get('Name')} (PID {proc.get('Id')})",
                            "severity": "CRITICAL",
                            "detail":   [f"Path: {proc.get('Path', 'Unknown')}",
                                         "This process name matches known hacking tools or RATs.",
                                         "Recommendation: Terminate immediately and investigate."]
                        })
        except Exception:
            pass
        return findings

    def _check_unsigned_services(self) -> list:
        """Find services running from paths not in typical system directories."""
        result = run_ps(
            "Get-WmiObject Win32_Service | "
            "Where-Object { $_.State -eq 'Running' -and $_.PathName -notmatch "
            "'System32|SysWOW64|Program Files|Windows' -and $_.PathName -ne $null } | "
            "Select-Object Name, PathName | ConvertTo-Json"
        )
        findings = []
        if not result["success"] or not result["stdout"]:
            return findings

        try:
            services = json.loads(result["stdout"])
            if isinstance(services, dict):
                services = [services]
            if services:
                for svc in services[:5]:  # Cap at 5 to avoid noise
                    findings.append({
                        "title":    f"Service running from unusual path: {svc.get('Name', '?')}",
                        "severity": "MEDIUM",
                        "detail":   [f"Path: {svc.get('PathName', 'Unknown')}",
                                     "Legitimate services typically run from System32 or Program Files.",
                                     "Recommendation: Verify this service is legitimate."]
                    })
        except Exception:
            pass
        return findings

    def _check_scheduled_tasks(self) -> list:
        """Flag scheduled tasks running from non-standard or temp locations."""
        result = run_ps(
            "Get-ScheduledTask | Where-Object {$_.State -eq 'Ready'} | "
            "Select-Object TaskName, @{N='Action';E={$_.Actions.Execute}} | "
            "Where-Object {$_.Action -match 'Temp|AppData|Downloads|Users\\\\Public'} | "
            "ConvertTo-Json"
        )
        findings = []
        if not result["success"] or not result["stdout"]:
            return findings

        try:
            tasks = json.loads(result["stdout"])
            if isinstance(tasks, dict):
                tasks = [tasks]
            if tasks:
                for task in tasks[:5]:
                    findings.append({
                        "title":    f"Scheduled task in suspicious location: {task.get('TaskName', '?')}",
                        "severity": "HIGH",
                        "detail":   [f"Executes: {task.get('Action', 'Unknown')}",
                                     "Malware often persists via scheduled tasks in user-writable directories.",
                                     "Recommendation: Review and remove if unauthorized."]
                    })
        except Exception:
            pass
        return findings
