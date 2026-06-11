"""
scanners/firewall.py - Checks firewall status and dangerous open ports
"""

from utils.ps_runner import run_ps, run_ps_json
import json

# Ports that are risky if exposed externally
DANGEROUS_PORTS = {
    21:   ("FTP",          "HIGH",     "Transmits credentials in plain text."),
    23:   ("Telnet",       "CRITICAL", "Completely unencrypted remote access."),
    135:  ("RPC",          "HIGH",     "Common attack vector for lateral movement."),
    139:  ("NetBIOS",      "HIGH",     "Legacy protocol, frequently exploited."),
    445:  ("SMB",          "CRITICAL", "EternalBlue / ransomware attack vector."),
    1433: ("MSSQL",        "HIGH",     "Database port should not be publicly exposed."),
    1723: ("PPTP VPN",     "MEDIUM",   "Outdated VPN protocol with known weaknesses."),
    3306: ("MySQL",        "HIGH",     "Database port should not be publicly exposed."),
    3389: ("RDP",          "HIGH",     "Common ransomware entry point. Restrict access."),
    5900: ("VNC",          "HIGH",     "Remote desktop often poorly secured."),
    8080: ("HTTP Alt",     "MEDIUM",   "Alternative HTTP - check if intentional."),
}


class FirewallScanner:
    def __init__(self, verbose=False):
        self.verbose = verbose

    def get_exposure(self, local_address):
        if local_address in ("127.0.0.1", "::1"):
            return "LOCALHOST"

        if local_address.startswith("192.168."):
            return "LAN"

        if local_address.startswith("10."):
            return "LAN"

        if local_address.startswith("172."):
            try:
                second_octet = int(local_address.split(".")[1])
                if 16 <= second_octet <= 31:
                    return "LAN"
            except (IndexError, ValueError):
                pass
        
        if local_address == "0.0.0.0":
            return "ALL_INTERFACES"

        return "UNKNOWN"

    def run(self) -> list:
        findings = []
        findings += self._check_firewall_profiles()
        findings += self._check_open_ports()
        findings += self._check_rdp_nla()
        return findings

    # ─── Checks ───────────────────────────────────────────────────

    def _check_firewall_profiles(self) -> list:
        result = run_ps(
        """
        Get-NetFirewallProfile |
        Select-Object Name, Enabled |
        ConvertTo-Json
        """
)
        
        findings = []
        if not result["success"] or not result["stdout"]:
            return findings

        try:
            profiles = json.loads(result["stdout"])
            if isinstance(profiles, dict):
                profiles = [profiles]
            for p in profiles:
                if not p.get("Enabled", True):
                    findings.append({
                        "title":    f"Firewall profile DISABLED: {p.get('Name', '?')}",
                        "severity": "CRITICAL",
                        "detail":   [f"The '{p['Name']}' firewall profile is turned off.",
                                     "Recommendation: Enable via 'Set-NetFirewallProfile -All -Enabled True'"]
                    })
        except Exception:
            pass
        return findings

    def _check_open_ports(self) -> list:
        result = run_ps(
        """
        Get-NetTCPConnection -State Listen |
        Select-Object LocalAddress, LocalPort, OwningProcess,
            @{Name='ProcessName';Expression={
            (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        }} |
        Sort-Object LocalPort -Unique |
        ConvertTo-Json
        """
    )
        findings = []
        if not result["success"] or not result["stdout"]:
            return findings

        try:
            connections = json.loads(result["stdout"])
            
            if isinstance(connections, dict):
                connections = [connections]

            port_map = {}

            for c in connections:
                port_map[c["LocalPort"]] = {
                "pid": c.get("OwningProcess"),
                "process": c.get("ProcessName"),
                "address": c.get("LocalAddress"),
                "exposure": self.get_exposure(
                    c.get("LocalAddress", "")
        )
    }
           
            
            open_ports = {c.get("LocalPort") for c in connections}

            for port, (service, severity, reason) in DANGEROUS_PORTS.items():

                proc = port_map.get(port, {})

                if port not in open_ports:
                    continue

                exposure = proc.get("exposure", "UNKNOWN")

                adjusted_severity = severity

                if exposure == "LOCALHOST":
                 adjusted_severity = "INFO"

                elif exposure == "LAN":
                 adjusted_severity = "LOW"

                process_name = proc.get("process")

                if not process_name:
                 process_name = "Unknown Service"

                pid = proc.get("pid", "?")

                findings.append({
                    "title": f"Dangerous port open: {port}/{service}",
                    "severity": adjusted_severity,
                     "detail": [
                        f"Listening process: {process_name} (PID {pid})",
                        f"Exposure level: {exposure}",
                        reason,
                        f"Recommendation: Close port {port} if not needed, or restrict with firewall rules."
                    ]
                })
            # Warn about unusually high number of listening ports
            if len(open_ports) > 20:
                findings.append({
                    "title":    f"High number of listening ports ({len(open_ports)} total)",
                    "severity": "LOW",
                    "detail":   ["Many open ports increase the attack surface.",
                                 "Recommendation: Audit and close unnecessary services."]
                })
        except Exception:
            pass
        return findings

    def _check_rdp_nla(self) -> list:
        """Check if RDP requires Network Level Authentication."""
        result = run_ps(
            "Get-ItemProperty -Path "
            "'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' "
            "-Name UserAuthentication -ErrorAction SilentlyContinue | "
            "Select-Object UserAuthentication | ConvertTo-Json"
        )
        findings = []
        if not result["success"] or not result["stdout"]:
            return findings

        try:
            data = json.loads(result["stdout"])
            if data.get("UserAuthentication") == 0:
                findings.append({
                    "title":    "RDP does not require Network Level Authentication (NLA)",
                    "severity": "HIGH",
                    "detail":   ["NLA forces authentication before a full RDP session is established.",
                                 "Recommendation: Enable NLA to reduce exposure to unauthenticated attacks."]
                })
        except Exception:
            pass
        return findings
