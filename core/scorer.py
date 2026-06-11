"""
core/scorer.py - Risk scoring logic

Each finding has a severity: CRITICAL, HIGH, MEDIUM, LOW, INFO
Score starts at 100 and is deducted based on findings.
Final score maps to a risk level.
"""

SEVERITY_WEIGHTS = {
    "CRITICAL": 15,
    "HIGH":     10,
    "MEDIUM":    5,
    "LOW":       1,
    "INFO":      0,
}

RISK_LEVELS = [
    (90, "SECURE",   "green"),
    (70, "LOW RISK", "cyan"),
    (50, "MODERATE", "yellow"),
    (30, "HIGH RISK","red"),
    (0,  "CRITICAL", "magenta"),
]


class Scorer:
    def score_findings(self, findings: list) -> list:
        """Attach a numeric weight to each finding."""
        for f in findings:
            f["weight"] = SEVERITY_WEIGHTS.get(f.get("severity", "INFO"), 0)
        return findings

    def calculate_total_score(self, all_results: list) -> dict:
        """
        Receives list of module result dicts:
          [{"module": str, "findings": [...]}, ...]
        Returns overall score and per-module breakdown.
        """
        total_deduction = 0
        module_scores = []

        for result in all_results:
            # Handle both single dict and list (run_all returns list)
            if isinstance(result, list):
                for r in result:
                    mod_deduction = sum(f["weight"] for f in r.get("findings", []))
                    mod_score = max(0, 100 - mod_deduction)
                    module_scores.append({
                        "module": r["module"],
                        "score": mod_score,
                        "findings_count": len(r.get("findings", [])),
                        "critical": sum(1 for f in r.get("findings", []) if f.get("severity") == "CRITICAL"),
                        "high":     sum(1 for f in r.get("findings", []) if f.get("severity") == "HIGH"),
                    })
                    total_deduction += mod_deduction
            else:
                mod_deduction = sum(f["weight"] for f in result.get("findings", []))
                mod_score = max(0, 100 - mod_deduction)
                module_scores.append({
                    "module": result["module"],
                    "score": mod_score,
                    "findings_count": len(result.get("findings", [])),
                    "critical": sum(1 for f in result.get("findings", []) if f.get("severity") == "CRITICAL"),
                    "high":     sum(1 for f in result.get("findings", []) if f.get("severity") == "HIGH"),
                })
                total_deduction += mod_deduction

                if module_scores:
                    overall = round(
                                sum(m["score"] for m in module_scores)
                                    / len(module_scores)
                                      )
                else: overall = 100
        risk_label, risk_color = self._get_risk_level(overall)

        return {
            "overall_score": overall,
            "risk_label":    risk_label,
            "risk_color":    risk_color,
            "module_scores": module_scores,
        }

    def _get_risk_level(self, score: int):
        for threshold, label, color in RISK_LEVELS:
            if score >= threshold:
                return label, color
        return "CRITICAL", "magenta"
