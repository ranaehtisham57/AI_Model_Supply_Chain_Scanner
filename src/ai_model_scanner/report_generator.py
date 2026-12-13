
import csv
import json
import re

from datetime import datetime, timezone
from pathlib import Path


class ReportGenerator:
    """
    Generates JSON and CSV reports from scanner results.

    JSON contains detailed analysis.
    CSV contains a compact repository-level summary.
    """

    SUPPORTED_FORMATS = {"json", "csv"}

    def __init__(self, output_dir="reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _validate_inputs(repository, features, rule_result, risk_result):
        """Validate report input structures."""

        inputs = {
            "repository": repository,
            "features": features,
            "rule_result": rule_result,
            "risk_result": risk_result
        }

        for name, value in inputs.items():
            if not isinstance(value, dict):
                raise TypeError(f"{name} must be a dictionary.")

    @staticmethod
    def _safe_filename(repo_id):
        """Convert a repository ID into a safe filename."""

        if not isinstance(repo_id, str) or not repo_id.strip():
            raise ValueError("A valid repository ID is required.")

        filename = repo_id.replace("/", "__")

        filename = re.sub(
            r"[^a-zA-Z0-9_.-]",
            "_",
            filename
        )

        return filename

    def _get_output_path(self, filename):
        """Ensure reports are written directly inside the output directory."""

        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("A valid filename is required.")

        if Path(filename).name != filename:
            raise ValueError("Filename must not contain directory paths.")

        output_path = self.output_dir / filename

        if output_path.resolve().parent != self.output_dir.resolve():
            raise ValueError("Invalid report output path.")

        return output_path

    @staticmethod
    def _json_serializer(value):
        """Handle objects that are not directly JSON serializable."""

        if isinstance(value, (datetime, Path)):
            return str(value)

        if hasattr(value, "to_dict"):
            return value.to_dict()

        return str(value)

    @staticmethod
    def _safe_csv_value(value):
        """Reduce spreadsheet formula-injection risk in CSV cells."""

        if isinstance(value, str):
            stripped = value.lstrip()

            if stripped.startswith(("=", "+", "-", "@", "\t", "\r")):
                return "'" + value

        return value

    def build_report(
        self,
        repository,
        features,
        rule_result,
        risk_result
    ):
        """Combine all scanner outputs into one report."""

        self._validate_inputs(
            repository,
            features,
            rule_result,
            risk_result
        )

        repo_id = repository.get("repo_id")

        if not isinstance(repo_id, str) or not repo_id.strip():
            raise ValueError("Repository ID is missing.")

        if features.get("repo_id") != repo_id:
            raise ValueError("Repository IDs do not match.")

        if rule_result.get("repo_id") != repo_id:
            raise ValueError("Rule result repository ID does not match.")

        if risk_result.get("repo_id") != repo_id:
            raise ValueError("Risk result repository ID does not match.")

        return {
            "report_version": "1.0",
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "repository": repository,
            "features": features,
            "security_analysis": {
                "total_rules_evaluated": rule_result.get(
                    "total_rules_evaluated", 0
                ),
                "total_findings": rule_result.get(
                    "total_findings", 0
                ),
                "findings": rule_result.get("findings", [])
            },
            "risk_assessment": risk_result,
            "disclaimer": (
                "This report contains heuristic security indicators. "
                "It does not establish that a repository is malicious "
                "or guarantee that it is safe."
            )
        }

    def generate_json(self, report, filename):
        """Save a complete report as JSON."""

        output_path = self._get_output_path(filename)

        with output_path.open("w", encoding="utf-8") as file:
            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False,
                default=self._json_serializer
            )

        return output_path

    def generate_csv(self, report, filename):
        """Save a compact repository summary as CSV."""

        output_path = self._get_output_path(filename)

        repository = report["repository"]
        features = report["features"]
        analysis = report["security_analysis"]
        risk = report["risk_assessment"]

        row = {
            "repo_id": repository.get("repo_id"),
            "publisher": repository.get("publisher"),
            "downloads": repository.get("downloads"),
            "likes": repository.get("likes"),
            "total_files": features.get("total_files"),
            "pickle_capable_file_count": features.get(
                "pickle_capable_file_count"
            ),
            "safetensors_file_count": features.get(
                "safetensors_file_count"
            ),
            "script_file_count": features.get("script_file_count"),
            "has_readme": features.get("has_readme"),
            "total_rules_evaluated": analysis.get(
                "total_rules_evaluated"
            ),
            "total_findings": analysis.get("total_findings"),
            "risk_score": risk.get("risk_score"),
            "risk_level": risk.get("risk_level"),
            "assessment_type": risk.get("assessment_type"),
            "generated_at": report.get("generated_at"),
            "findings_json": json.dumps(
                analysis.get("findings", []),
                ensure_ascii=False,
                default=self._json_serializer
            )
        }

        row = {
            key: self._safe_csv_value(value)
            for key, value in row.items()
        }

        with output_path.open(
            "w",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=list(row.keys())
            )

            writer.writeheader()
            writer.writerow(row)

        return output_path

    def generate_report(
        self,
        repository,
        features,
        rule_result,
        risk_result,
        formats=None
    ):
        """Generate requested report formats."""

        if formats is None:
            formats = ["json", "csv"]

        if not isinstance(formats, (list, tuple)) or not formats:
            raise ValueError("Formats must be a non-empty list or tuple.")

        normalized_formats = []

        for report_format in formats:

            if not isinstance(report_format, str):
                raise ValueError("Every report format must be a string.")

            report_format = report_format.lower().strip()

            if report_format not in self.SUPPORTED_FORMATS:
                raise ValueError(
                    f"Unsupported report format: {report_format}"
                )

            if report_format not in normalized_formats:
                normalized_formats.append(report_format)

        report = self.build_report(
            repository,
            features,
            rule_result,
            risk_result
        )

        safe_name = self._safe_filename(
            repository["repo_id"]
        )

        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%dT%H%M%S%fZ")

        generated_files = {}

        for report_format in normalized_formats:

            filename = f"{safe_name}_{timestamp}.{report_format}"

            if report_format == "json":
                path = self.generate_json(report, filename)

            else:
                path = self.generate_csv(report, filename)

            generated_files[report_format] = path

        return generated_files
