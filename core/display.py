"""
core/display.py - All terminal output, colors, banners, and final report
"""

import os
import platform
from datetime import datetime
from core.scorer import Scorer

# ANSI color codes
COLORS = {
    "red":     "\033[91m",
    "green":   "\033[92m",
    "yellow":  "\033[93m",
    "cyan":    "\033[96m",
    "magenta": "\033[95m",
    "white":   "\033[97m",
    "gray":    "\033[90m",
    "bold":    "\033[1m",
    "reset":   "\033[0m",
}

SEVERITY_COLORS = {
    "CRITICAL": "magenta",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "cyan",
    "INFO":     "gray",
}

SEVERITY_ICONS = {
    "CRITICAL": "💀",
    "HIGH":     "🔴",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "INFO":     "ℹ️ ",
}


class Display:
    def __init__(self, use_color=True, verbose=False):
        self.use_color = use_color and self._supports_color()
        self.verbose = verbose
        self.scorer = Scorer()

    def _supports_color(self):
        return hasattr(os, "isatty") and os.isatty(1)

    def c(self, text, color):
        if not self.use_color:
            return text
        return f"{COLORS.get(color, '')}{text}{COLORS['reset']}"

    def banner(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        host = platform.node()
        os_info = f"{platform.system()} {platform.release()}"

        print()
        print(self.c("╔══════════════════════════════════════════════════╗", "cyan"))
        print(self.c("║", "cyan") + self.c("        WinScout - Windows Security Scanner       ", "bold") + self.c("║", "cyan"))
        print(self.c("║", "cyan") + self.c("           Threat & Vulnerability Analyzer        ", "gray") + self.c("║", "cyan"))
        print(self.c("╚══════════════════════════════════════════════════╝", "cyan"))
        print(self.c(f"  Host     : {host}", "gray"))
        print(self.c(f"  OS       : {os_info}", "gray"))
        print(self.c(f"  Started  : {now}", "gray"))
        print()

    def section_header(self, title):
        print()
        print(self.c(f"  ┌─ {title.upper()} ", "cyan") + self.c("─" * (44 - len(title)), "gray"))

    def show_findings(self, findings: list):
        if not findings:
            print(self.c("  │  ✅  No issues found.", "green"))
            return

        for f in findings:
            severity = f.get("severity", "INFO")
            icon     = SEVERITY_ICONS.get(severity, "  ")
            color    = SEVERITY_COLORS.get(severity, "gray")
            label    = self.c(f"[{severity:<8}]", color)
            title    = self.c(f.get("title", "Unknown"), "white")
            print(f"  │  {icon}  {label}  {title}")
            if self.verbose and f.get("detail"):
                for line in f["detail"]:
                    print(self.c(f"  │            → {line}", "gray"))

    def final_report(self, results):
        # Normalize to list
        if isinstance(results, dict):
            results = [results]

        score_data = self.scorer.calculate_total_score(results)
        overall    = score_data["overall_score"]
        risk_label = score_data["risk_label"]
        risk_color = score_data["risk_color"]

        print()
        print(self.c("╔══════════════════════════════════════════════════╗", "cyan"))
        print(self.c("║", "cyan") + self.c("                  SCAN RESULTS                    ", "bold") + self.c("║", "cyan"))
        print(self.c("╠══════════════════════════════════════════════════╣", "cyan"))

        # Per-module scores
        for m in score_data["module_scores"]:
            bar   = self._score_bar(m["score"])
            score = self.c(f"{m['score']:>3}/100", self._score_color(m["score"]))
            name  = m["module"][:30].ljust(30)
            crit  = self.c(f"C:{m['critical']}", "magenta") if m["critical"] else self.c(f"C:{m['critical']}", "gray")
            high  = self.c(f"H:{m['high']}", "red") if m["high"] else self.c(f"H:{m['high']}", "gray")
            print(self.c("║", "cyan") + f"  {name} {score}  {crit} {high}  " + self.c("║", "cyan"))

        print(self.c("╠══════════════════════════════════════════════════╣", "cyan"))

        # Overall score
        score_str  = self.c(f"{overall}/100", self._score_color(overall))
        risk_str   = self.c(f"[ {risk_label} ]", risk_color)
        print(self.c("║", "cyan") + f"  {'OVERALL SCORE':<30} {score_str}  {risk_str}  " + self.c("║", "cyan"))
        print(self.c("╚══════════════════════════════════════════════════╝", "cyan"))
        print()

        # Recommendation
        self._print_recommendation(overall)
        print()

    def _score_bar(self, score, width=10):
        filled = int(score / 100 * width)
        bar = "█" * filled + "░" * (width - filled)
        return self.c(bar, self._score_color(score))

    def _score_color(self, score):
        if score >= 90: return "green"
        if score >= 70: return "cyan"
        if score >= 50: return "yellow"
        if score >= 30: return "red"
        return "magenta"

    def _print_recommendation(self, score):
        if score >= 90:
            msg = "✅  System looks good! Keep patching and monitoring regularly."
        elif score >= 70:
            msg = "🔵  Low risk. Review the findings above and address HIGH items."
        elif score >= 50:
            msg = "🟡  Moderate risk. Prioritize CRITICAL and HIGH findings immediately."
        elif score >= 30:
            msg = "🔴  High risk! Multiple vulnerabilities detected. Take action now."
        else:
            msg = "💀  Critical state! System is severely exposed. Immediate remediation required."
        print(f"  {self.c(msg, 'white')}")
