
from unittest.mock import Mock

import pytest

from ai_model_scanner import cli


def test_parser_accepts_scan_command():
    parser = cli.build_parser()

    args = parser.parse_args([
        "scan",
        "google-bert/bert-base-uncased"
    ])

    assert args.command == "scan"
    assert args.repo_ids == ["google-bert/bert-base-uncased"]
    assert args.format == ["json", "csv"]


def test_parser_accepts_custom_format():
    parser = cli.build_parser()

    args = parser.parse_args([
        "scan",
        "google-bert/bert-base-uncased",
        "--format",
        "json"
    ])

    assert args.format == ["json"]


def test_invalid_repository_ids_return_failure():
    result = cli.main([
        "scan",
        "invalid-repository"
    ])

    assert result == 1


def test_scan_repository_pipeline():
    hub = Mock()
    cache = Mock()
    metadata = Mock()
    extractor = Mock()
    rules = Mock()
    scorer = Mock()
    reports = Mock()

    repository = {
        "repo_id": "google-bert/test-model"
    }

    hub.get_repository.return_value = repository

    cache.is_cache_fresh.return_value = False

    metadata.process_repository.return_value = {
        "repo_id": "google-bert/test-model"
    }

    extractor.extract_features.return_value = {
        "repo_id": "google-bert/test-model"
    }

    rules.evaluate.return_value = {
        "repo_id": "google-bert/test-model",
        "findings": []
    }

    scorer.calculate_risk.return_value = {
        "risk_score": 10,
        "risk_level": "low",
        "total_findings": 0
    }

    reports.generate_report.return_value = {
        "json": "reports/test.json"
    }

    result = cli.scan_repository(
        repo_id="google-bert/test-model",
        hub_client=hub,
        metadata_processor=metadata,
        feature_extractor=extractor,
        rule_engine=rules,
        risk_scorer=scorer,
        report_generator=reports,
        cache_store=cache,
        formats=["json"]
    )

    assert result["risk_score"] == 10

    hub.get_repository.assert_called_once_with(
        "google-bert/test-model"
    )

    cache.save_repository.assert_called_once_with(repository)

    metadata.process_repository.assert_called_once()
    extractor.extract_features.assert_called_once()
    rules.evaluate.assert_called_once()
    scorer.calculate_risk.assert_called_once()
    reports.generate_report.assert_called_once()


def test_scan_repository_failure_propagates():
    hub = Mock()
    cache = Mock()

    cache.is_cache_fresh.return_value = False
    hub.get_repository.side_effect = RuntimeError("API unavailable")

    with pytest.raises(RuntimeError, match="API unavailable"):
        cli.scan_repository(
            repo_id="google-bert/test-model",
            hub_client=hub,
            metadata_processor=Mock(),
            feature_extractor=Mock(),
            rule_engine=Mock(),
            risk_scorer=Mock(),
            report_generator=Mock(),
            cache_store=cache,
            formats=["json"]
        )

    cache.save_repository.assert_not_called()
