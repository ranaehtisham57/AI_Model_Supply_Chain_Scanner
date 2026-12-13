
import math


class RiskScorer:
    """
    Calculates a heuristic risk score from Rule Engine findings.

    The score is an indicator for prioritizing manual review.
    It is not a malware probability or security verdict.
    """

    MAX_SCORE = 100

    RISK_LEVELS = [
        (19, "low"),
        (39, "moderate"),
        (69, "high"),
        (100, "critical")
    ]

    @staticmethod
    def _validate_findings(findings):
        """Validate the findings received from the Rule Engine."""

        if not isinstance(findings, list):
            raise TypeError("Findings must be provided as a list.")

        for finding in findings:

            if not isinstance(finding, dict):
                raise ValueError("Each finding must be a dictionary.")

            points = finding.get("points")

            if (
                isinstance(points, bool)
                or not isinstance(points, (int, float))
                or points < 0
                or (
                    isinstance(points, float)
                    and not math.isfinite(points)
                )
            ):
                raise ValueError(
                    "Every finding must have finite, "
                    "non-negative numeric points."
                )

    @classmethod
    def _get_risk_level(cls, score):
        """Map a numerical score to a risk category."""

        for upper_limit, level in cls.RISK_LEVELS:

            if score <= upper_limit:
                return level

        return "critical"

    def calculate_risk(self, rule_engine_result):
        """
        Calculate the repository risk score.

        Accepts the complete result returned by RuleEngine.evaluate().
        """

        if not isinstance(rule_engine_result, dict):
            raise TypeError("Rule engine result must be a dictionary.")

        findings = rule_engine_result.get("findings")

        self._validate_findings(findings)

        raw_score = sum(
            finding["points"]
            for finding in findings
        )

        final_score = min(
            round(raw_score, 2),
            self.MAX_SCORE
        )

        risk_level = self._get_risk_level(final_score)

        return {
            "repo_id": rule_engine_result.get("repo_id"),
            "raw_score": round(raw_score, 2),
            "risk_score": final_score,
            "risk_level": risk_level,
            "total_findings": len(findings),
            "max_possible_score": self.MAX_SCORE,
            "assessment_type": "heuristic",
            "assessment_note": (
                "This score is a heuristic indicator, "
                "not a malware probability or verified security verdict."
            )
        }
