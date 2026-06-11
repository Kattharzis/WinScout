"""
core/engine.py - Orchestrates all scan modules and aggregates results
"""

from scanners.users import UserScanner
from scanners.firewall import FirewallScanner
from scanners.processes import ProcessScanner
from core.scorer import Scorer


class ScanEngine:
    def __init__(self, display, verbose=False):
        self.display = display
        self.verbose = verbose
        self.scorer = Scorer()

    def run_users_scan(self):
        self.display.section_header("Users & Privileges")
        scanner = UserScanner(verbose=self.verbose)
        findings = scanner.run()
        scored = self.scorer.score_findings(findings)
        self.display.show_findings(scored)
        return {"module": "Users & Privileges", "findings": scored}

    def run_firewall_scan(self):
        self.display.section_header("Firewall & Open Ports")
        scanner = FirewallScanner(verbose=self.verbose)
        findings = scanner.run()
        scored = self.scorer.score_findings(findings)
        self.display.show_findings(scored)
        return {"module": "Firewall & Open Ports", "findings": scored}

    def run_processes_scan(self):
        self.display.section_header("Services & Processes")
        scanner = ProcessScanner(verbose=self.verbose)
        findings = scanner.run()
        scored = self.scorer.score_findings(findings)
        self.display.show_findings(scored)
        return {"module": "Services & Processes", "findings": scored}

    def run_all(self):
        results = []
        results.append(self.run_users_scan())
        results.append(self.run_firewall_scan())
        results.append(self.run_processes_scan())
        return results
