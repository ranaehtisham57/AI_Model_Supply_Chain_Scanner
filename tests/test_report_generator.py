
import csv
import json

import pytest

from ai_model_scanner.report_generator import ReportGenerator


@pytest.fixture
def generator(tmp_path):
    return ReportGenerator(output_dir=tmp_path)


@pytest.fixture
def sample_data():
    repository = {
        "repo_id": "google-bert/test-model",
        "publisher": "google-bert",
        "downloads": 1000,
        "likes": 50
    }

    features = {
        "repo_id": "google-bert/test-model",
        "total_files": 5,
        "pickle_capable_file_count": 1,
        "safetensors_file_count": 1,
        "script_file_count": 1,
        "has_readme": True
    }

    rule_result = {
        "repo_id": "google-bert/test-model",
        "total_rules_evaluated": 5,
        "total_findings": 1,
        "findings": [
            {
                "rule_id": "R001",
                "name": "Pickle Format Detected",
                "severity": "medium",
                "points": 20,
                "evidence": {
                    "field": "pickle_capable_file_count",
                    "observed_value": 1
                }
            }
        ]
    }

    risk_result = {
        "repo_id": "google-bert/test-model",
        "raw_score": 20,
        "risk_score": 20,
        "risk_level": "moderate",
        "total_findings": 1,
        "max_possible_score": 100,
        "assessment_type": "heuristic"
    }

    return repository, features, rule_result, risk_result


def test_build_report(generator, sample_data):
    report = generator.build_report(*sample_data)

    assert report["report_version"] == "1.0"
    assert report["repository"]["repo_id"] == "google-bert/test-model"
    assert report["risk_assessment"]["risk_score"] == 20


def test_generate_json(generator, sample_data):
    repository, features, rule_result, risk_result = sample_data

    report = generator.build_report(
        repository,
        features,
        rule_result,
        risk_result
    )

    path = generator.generate_json(report, "test_report.json")

    assert path.exists()

    with path.open(encoding="utf-8") as file:
        saved_report = json.load(file)

    assert saved_report["risk_assessment"]["risk_level"] == "moderate"


def test_generate_csv(generator, sample_data):
    repository, features, rule_result, risk_result = sample_data

    report = generator.build_report(
        repository,
        features,
        rule_result,
        risk_result
    )

    path = generator.generate_csv(report, "test_report.csv")

    assert path.exists()

    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["repo_id"] == "google-bert/test-model"
    assert rows[0]["risk_level"] == "moderate"


def test_generate_both_formats(generator, sample_data):
    generated = generator.generate_report(*sample_data)

    assert "json" in generated
    assert "csv" in generated

    assert generated["json"].exists()
    assert generated["csv"].exists()


def test_generate_only_json(generator, sample_data):
    generated = generator.generate_report(
        *sample_data,
        formats=["json"]
    )

    assert list(generated.keys()) == ["json"]


def test_unsupported_format(generator, sample_data):
    with pytest.raises(ValueError):
        generator.generate_report(
            *sample_data,
            formats=["xml"]
        )


def test_invalid_format_input(generator, sample_data):
    with pytest.raises(ValueError):
        generator.generate_report(
            *sample_data,
            formats="json"
        )


def test_repository_id_mismatch(generator, sample_data):
    repository, features, rule_result, risk_result = sample_data

    risk_result["repo_id"] = "different/model"

    with pytest.raises(ValueError):
        generator.build_report(
            repository,
            features,
            rule_result,
            risk_result
        )


def test_invalid_repository_id(generator, sample_data):
    repository, features, rule_result, risk_result = sample_data

    repository["repo_id"] = ""

    with pytest.raises(ValueError):
        generator.build_report(
            repository,
            features,
            rule_result,
            risk_result
        )


def test_report_disclaimer(generator, sample_data):
    report = generator.build_report(*sample_data)

    assert "does not establish" in report["disclaimer"]
