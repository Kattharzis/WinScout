"""
utils/ps_runner.py - Safe subprocess wrapper for PowerShell commands
"""

import subprocess
import json
import sys


def run_ps(command: str, timeout: int = 30) -> dict:
    """
    Runs a PowerShell command and returns:
      {
        "success": bool,
        "stdout": str,
        "stderr": str,
        "returncode": int
      }
    """
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return {
            "success":    result.returncode == 0,
            "stdout":     result.stdout.strip(),
            "stderr":     result.stderr.strip(),
            "returncode": result.returncode,
        }
    except FileNotFoundError:
        return {
            "success":    False,
            "stdout":     "",
            "stderr":     "PowerShell not found. Is this a Windows system?",
            "returncode": -1,
        }
    except subprocess.TimeoutExpired:
        return {
            "success":    False,
            "stdout":     "",
            "stderr":     f"Command timed out after {timeout}s.",
            "returncode": -2,
        }
    except Exception as e:
        return {
            "success":    False,
            "stdout":     "",
            "stderr":     str(e),
            "returncode": -3,
        }


def run_ps_json(command: str, timeout: int = 30) -> list | dict | None:
    """
    Runs a PowerShell command expecting JSON output (ConvertTo-Json).
    Returns parsed object or None on failure.
    """
    result = run_ps(command + " | ConvertTo-Json -Depth 3", timeout=timeout)
    if not result["success"] or not result["stdout"]:
        return None
    try:
        return json.loads(result["stdout"])
    except json.JSONDecodeError:
        return None


def is_windows() -> bool:
    return sys.platform.startswith("win")


def is_admin() -> bool:
    """Check if the script is running with administrator privileges."""
    if not is_windows():
        return False
    result = run_ps(
        "(New-Object Security.Principal.WindowsPrincipal "
        "[Security.Principal.WindowsIdentity]::GetCurrent())"
        ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
    )
    return result["stdout"].strip().lower() == "true"
