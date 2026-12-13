
import json
import pytest

from ai_model_scanner.rule_engine import RuleEngine


@pytest.fixture
def rules_file(tmp_path):
    rules = {
        "rules": [
            {
                "id": "R001",
                "name": "Pickle Format Detected",
                "description": "Pickle-capable file detected.",
                "severity": "medium",
                "points": 20,
                "field": "pickle_capable_file_count",
                "operator": "greater_than",
                "value": 0,
                "recommendation": "Inspect the file."
            },
            {
                "id": "R002",
                "name": "README Missing",
                "description": "README not found.",
                "severity": "low",
                "points": 5,
                "field": "has_readme",
                "operator": "equals",
                "value": False,
                "recommendation": "Review repository documentation."
            },
            {
                "id": "R003",
                "name": "Security Status Unknown",
                "description": "Security status unavailable.",
                "severity": "info",
                "points": 0,
                "field": "security_status.available",
                "operator": "equals",
                "value": False,
                "recommendation": "Treat security status as unknown."
            }
        ]
    }

    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")

    return path


@pytest.fixture
def engine(rules_file):
    return RuleEngine(rules_path=rules_file)


@pytest.fixture
def sample_features():
    return {
        "repo_id": "google-bert/test-model",
        "pickle_capable_file_count": 1,
        "has_readme": False,
        "security_status": {
            "available": False,
            "data": None
        }
    }


def test_rules_load_successfully(engine):
    assert len(engine.rules) == 3


def test_pickle_rule_matches(engine, sample_features):
    finding = engine.evaluate_rule(
        sample_features,
        engine.rules[0]
    )

    assert finding is not None
    assert finding["rule_id"] == "R001"
    assert finding["severity"] == "medium"
    assert finding["evidence"]["observed_value"] == 1


def test_non_matching_rule_returns_none(engine):
    features = {"has_readme": True}

    finding = engine.evaluate_rule(features, engine.rules[1])

    assert finding is None


def test_all_matching_rules_are_returned(
    engine, sample_features
):
    result = engine.evaluate(sample_features)

    assert result["total_rules_evaluated"] == 3
    assert result["total_findings"] == 3


def test_missing_field_does_not_match(engine):
    features = {"repo_id": "google-bert/test-model"}

    finding = engine.evaluate_rule(features, engine.rules[0])

    assert finding is None


def test_nested_field_lookup(engine, sample_features):
    finding = engine.evaluate_rule(
        sample_features,
        engine.rules[2]
    )

    assert finding is not None
    assert finding["rule_id"] == "R003"


def test_invalid_input_type(engine):
    with pytest.raises(TypeError):
        engine.evaluate("invalid")


def test_missing_configuration_file(tmp_path):
    missing_path = tmp_path / "missing.json"

    with pytest.raises(FileNotFoundError):
        RuleEngine(rules_path=missing_path)


def test_invalid_operator_is_rejected(tmp_path, rules_file):
    configuration = json.loads(
        rules_file.read_text(encoding="utf-8")
    )

    configuration["rules"][0]["operator"] = "contains"

    invalid_path = tmp_path / "invalid_rules.json"
    invalid_path.write_text(
        json.dumps(configuration),
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        RuleEngine(rules_path=invalid_path)


def test_duplicate_rule_ids_are_rejected(tmp_path, rules_file):
    configuration = json.loads(
        rules_file.read_text(encoding="utf-8")
    )

    configuration["rules"][1]["id"] = "R001"

    invalid_path = tmp_path / "duplicate_rules.json"
    invalid_path.write_text(
        json.dumps(configuration),
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        RuleEngine(rules_path=invalid_path)
