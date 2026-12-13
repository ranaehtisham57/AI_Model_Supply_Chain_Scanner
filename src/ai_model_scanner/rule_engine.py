
import json
from pathlib import Path


class RuleEngine:
    """
    Evaluates extracted repository features against
    configurable security rules.

    Produces explainable findings, not malware verdicts.
    """

    SUPPORTED_OPERATORS = {
        "equals",
        "greater_than",
        "less_than"
    }

    VALID_SEVERITIES = {
        "info",
        "low",
        "medium",
        "high",
        "critical"
    }

    def __init__(self, rules_path=None):
        if rules_path is None:
            project_root = Path(__file__).resolve().parents[2]
            rules_path = project_root / "config" / "scanner_rules.json"

        self.rules_path = Path(rules_path)
        self.rules = self._load_rules()

    def _load_rules(self):
        """Load and validate the JSON rule configuration."""

        if not self.rules_path.exists():
            raise FileNotFoundError(
                f"Rules configuration not found: {self.rules_path}"
            )

        with self.rules_path.open("r", encoding="utf-8") as file:
            configuration = json.load(file)

        if not isinstance(configuration, dict):
            raise ValueError("Rule configuration must be a JSON object.")

        rules = configuration.get("rules")

        if not isinstance(rules, list):
            raise ValueError("'rules' must be a list.")

        validated_rules = []
        seen_ids = set()

        required_fields = {
            "id",
            "name",
            "description",
            "severity",
            "points",
            "field",
            "operator",
            "value",
            "recommendation"
        }

        for rule in rules:

            if not isinstance(rule, dict):
                raise ValueError("Every rule must be a JSON object.")

            missing_fields = required_fields - rule.keys()

            if missing_fields:
                raise ValueError(
                    f"Rule is missing fields: {sorted(missing_fields)}"
                )

            if not isinstance(rule["id"], str) or not rule["id"].strip():
                raise ValueError("Rule ID must be a non-empty string.")

            if rule["id"] in seen_ids:
                raise ValueError(f"Duplicate rule ID: {rule['id']}")

            if rule["operator"] not in self.SUPPORTED_OPERATORS:
                raise ValueError(
                    f"Unsupported operator: {rule['operator']}"
                )

            if rule["severity"] not in self.VALID_SEVERITIES:
                raise ValueError(
                    f"Invalid severity: {rule['severity']}"
                )

            points = rule["points"]

            if (
                isinstance(points, bool)
                or not isinstance(points, (int, float))
                or points < 0
            ):
                raise ValueError(
                    f"Rule {rule['id']} has invalid points."
                )

            if not isinstance(rule["field"], str) or not rule["field"]:
                raise ValueError("Rule field must be a non-empty string.")

            for text_field in (
                "name",
                "description",
                "recommendation"
            ):
                if not isinstance(rule[text_field], str):
                    raise ValueError(
                        f"Rule {rule['id']}: {text_field} must be a string."
                    )

            seen_ids.add(rule["id"])
            validated_rules.append(rule)

        return validated_rules

    @staticmethod
    def _get_nested_value(data, field):
        """Retrieve a value using a dotted field path."""

        current = data

        for part in field.split("."):

            if not isinstance(current, dict) or part not in current:
                return None

            current = current[part]

        return current

    @staticmethod
    def _compare(actual, operator, expected):
        """Compare a feature value against a rule condition."""

        if actual is None:
            return False

        if operator == "equals":
            return type(actual) is type(expected) and actual == expected

        if operator == "greater_than":
            if (
                isinstance(actual, bool)
                or isinstance(expected, bool)
                or not isinstance(actual, (int, float))
                or not isinstance(expected, (int, float))
            ):
                return False

            return actual > expected

        if operator == "less_than":
            if (
                isinstance(actual, bool)
                or isinstance(expected, bool)
                or not isinstance(actual, (int, float))
                or not isinstance(expected, (int, float))
            ):
                return False

            return actual < expected

        return False

    def evaluate_rule(self, features, rule):
        """Evaluate one rule and return a finding if it matches."""

        actual_value = self._get_nested_value(
            features,
            rule["field"]
        )

        matched = self._compare(
            actual_value,
            rule["operator"],
            rule["value"]
        )

        if not matched:
            return None

        return {
            "rule_id": rule["id"],
            "name": rule["name"],
            "severity": rule["severity"],
            "points": rule["points"],
            "description": rule["description"],
            "evidence": {
                "field": rule["field"],
                "observed_value": actual_value,
                "operator": rule["operator"],
                "expected_value": rule["value"]
            },
            "recommendation": rule["recommendation"]
        }

    def evaluate(self, features):
        """
        Evaluate all configured rules against repository features.

        Returns all matching findings.
        """

        if not isinstance(features, dict):
            raise TypeError("Features must be provided as a dictionary.")

        findings = []

        for rule in self.rules:
            finding = self.evaluate_rule(features, rule)

            if finding is not None:
                findings.append(finding)

        return {
            "repo_id": features.get("repo_id"),
            "total_rules_evaluated": len(self.rules),
            "total_findings": len(findings),
            "findings": findings
        }
