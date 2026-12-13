
import pytest

from ai_model_scanner.risk_scorer import RiskScorer


@pytest.fixture
def scorer():
    return RiskScorer()


@pytest.fixture
def sample_rule_result():
    return {
        "repo_id": "google-bert/test-model",
        "total_rules_evaluated": 5,
        "total_findings": 3,
        "findings": [
            {"rule_id": "R001", "points": 20},
            {"rule_id": "R003", "points": 5},
            {"rule_id": "R004", "points": 5}
        ]
    }


def test_calculate_risk_score(scorer, sample_rule_result):
    result = scorer.calculate_risk(sample_rule_result)

    assert result["risk_score"] == 30
    assert result["risk_level"] == "moderate"


def test_low_risk_category(scorer):
    result = scorer.calculate_risk({
        "repo_id": "example/model",
        "findings": [{"points": 10}]
    })

    assert result["risk_level"] == "low"


def test_high_risk_category(scorer):
    result = scorer.calculate_risk({
        "repo_id": "example/model",
        "findings": [{"points": 50}]
    })

    assert result["risk_level"] == "high"


def test_critical_risk_category(scorer):
    result = scorer.calculate_risk({
        "repo_id": "example/model",
        "findings": [{"points": 75}]
    })

    assert result["risk_level"] == "critical"


def test_score_is_capped_at_100(scorer):
    result = scorer.calculate_risk({
        "repo_id": "example/model",
        "findings": [
            {"points": 80},
            {"points": 50}
        ]
    })

    assert result["raw_score"] == 130
    assert result["risk_score"] == 100
    assert result["risk_level"] == "critical"


def test_empty_findings(scorer):
    result = scorer.calculate_risk({
        "repo_id": "example/model",
        "findings": []
    })

    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"
    assert result["total_findings"] == 0


def test_invalid_input_type(scorer):
    with pytest.raises(TypeError):
        scorer.calculate_risk("invalid")


def test_negative_points_are_rejected(scorer):
    with pytest.raises(ValueError):
        scorer.calculate_risk({
            "repo_id": "example/model",
            "findings": [{"points": -10}]
        })


def test_boolean_points_are_rejected(scorer):
    with pytest.raises(ValueError):
        scorer.calculate_risk({
            "repo_id": "example/model",
            "findings": [{"points": True}]
        })


def test_missing_findings_are_rejected(scorer):
    with pytest.raises(TypeError):
        scorer.calculate_risk({
            "repo_id": "example/model"
        })


def test_assessment_is_heuristic(scorer):
    result = scorer.calculate_risk({
        "repo_id": "example/model",
        "findings": []
    })

    assert result["assessment_type"] == "heuristic"
    assert "not a malware probability" in result["assessment_note"]
