"""
scanners/users.py - Scans user accounts and privilege configurations
"""

from utils.ps_runner import run_ps, run_ps_json, is_admin


class UserScanner:
    def __init__(self, verbose=False):
        self.verbose = verbose

    def run(self) -> list:
        findings = []
        findings += self._check_guest_account()
        findings += self._check_admin_members()
        findings += self._check_password_policy()
        findings += self._check_inactive_admins()
        findings += self._check_autologon()
        return findings

    # ─── Checks ───────────────────────────────────────────────────

    def _check_guest_account(self) -> list:
        result = run_ps("Get-LocalUser -Name 'Guest' | Select-Object Enabled | ConvertTo-Json")
        findings = []
        if result["success"] and "True" in result["stdout"]:
            findings.append({
                "title":    "Guest account is enabled",
                "severity": "HIGH",
                "detail":   [
                    "The built-in Guest account allows unauthenticated access.",
                    "Recommendation: Disable via 'Disable-LocalUser -Name Guest'",
                ]
            })
        return findings

    def _check_admin_members(self) -> list:
        result = run_ps(
            "Get-LocalGroupMember -Group 'Administrators' | "
            "Select-Object Name | ConvertTo-Json"
        )
        findings = []
        if not result["success"]:
            return findings

        import json
        try:
            members = json.loads(result["stdout"])
            if isinstance(members, dict):
                members = [members]
            # Flag if more than 2 admins (built-in + one real admin)
            if len(members) > 2:
                names = [m.get("Name", "?") for m in members]
                findings.append({
                    "title":    f"Excessive admin accounts ({len(members)} members in Administrators group)",
                    "severity": "MEDIUM",
                    "detail":   [f"Members: {', '.join(names)}",
                                 "Recommendation: Apply principle of least privilege."]
                })
        except Exception:
            pass
        return findings

    def _check_password_policy(self) -> list:
        result = run_ps("net accounts")
        findings = []
        if not result["success"]:
            return findings

        lines = result["stdout"].lower()
        # Check max password age
        if "maximum password age (days):" in lines:
            for line in result["stdout"].splitlines():
                if "Maximum password age" in line:
                    val = line.split(":")[-1].strip()
                    if val.lower() in ("unlimited", "never"):
                        findings.append({
                            "title":    "Password never expires (no maximum age set)",
                            "severity": "MEDIUM",
                            "detail":   ["Passwords should expire periodically.",
                                         "Recommendation: Set maximum password age via Group Policy."]
                        })
        # Check minimum length
        for line in result["stdout"].splitlines():
            if "Minimum password length" in line:
                try:
                    length = int(line.split(":")[-1].strip())
                    if length < 8:
                        findings.append({
                            "title":    f"Weak minimum password length ({length} chars)",
                            "severity": "HIGH",
                            "detail":   ["Minimum recommended: 12 characters.",
                                         "Recommendation: Set via 'net accounts /minpwlen:12'"]
                        })
                except ValueError:
                    pass
        return findings

    def _check_inactive_admins(self) -> list:
        """Flag admin accounts that haven't logged in for 90+ days."""
        result = run_ps(
            "$cutoff = (Get-Date).AddDays(-90); "
            "Get-LocalUser | Where-Object { "
            "  $_.Enabled -eq $true -and "
            "  ($_.LastLogon -eq $null -or $_.LastLogon -lt $cutoff) "
            "} | Select-Object Name, LastLogon | ConvertTo-Json"
        )
        findings = []
        if not result["success"] or not result["stdout"]:
            return findings

        import json
        try:
            users = json.loads(result["stdout"])
            if isinstance(users, dict):
                users = [users]
            if users:
                names = [u.get("Name", "?") for u in users]
                findings.append({
                    "title":    f"Stale accounts inactive for 90+ days ({len(users)} found)",
                    "severity": "LOW",
                    "detail":   [f"Accounts: {', '.join(names)}",
                                 "Recommendation: Disable or remove unused accounts."]
                })
        except Exception:
            pass
        return findings

    def _check_autologon(self) -> list:
        result = run_ps(
            "Get-ItemProperty -Path "
            "'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' "
            "-Name AutoAdminLogon -ErrorAction SilentlyContinue | "
            "Select-Object AutoAdminLogon | ConvertTo-Json"
        )
        findings = []
        if result["success"] and '"1"' in result["stdout"]:
            findings.append({
                "title":    "AutoAdminLogon is enabled (auto-login configured)",
                "severity": "CRITICAL",
                "detail":   ["System logs in automatically — credentials may be stored in registry.",
                             "Recommendation: Disable AutoAdminLogon immediately."]
            })
        return findings
