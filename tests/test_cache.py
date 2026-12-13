
import pytest

from datetime import datetime, timezone, timedelta

from src.ai_model_scanner.cache_store import CacheStore


@pytest.fixture
def cache(tmp_path):
    db_path = tmp_path / "test_scanner.db"
    return CacheStore(db_path)


def sample_repository(repo_id="google-bert/bert-base-uncased"):
    return {
        "repo_id": repo_id,
        "publisher": "google-bert",
        "model_name": "bert-base-uncased",
        "downloads": 1000,
        "likes": 50,
        "files": ["config.json", "model.safetensors"],
        "security_status": {
            "available": False,
            "data": None
        },
        "collected_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "collection_status": "success"
    }


def test_save_repository(cache):

    repository = sample_repository()

    cache.save_repository(repository)

    assert cache.repository_exists(repository["repo_id"])


def test_get_repository(cache):

    repository = sample_repository()

    cache.save_repository(repository)

    result = cache.get_repository(repository["repo_id"])

    assert result["repo_id"] == repository["repo_id"]
    assert result["downloads"] == 1000


def test_missing_repository(cache):

    result = cache.get_repository("unknown/model")

    assert result is None


def test_duplicate_repository_update(cache):

    repository = sample_repository()

    cache.save_repository(repository)

    repository["downloads"] = 5000

    cache.save_repository(repository)

    assert cache.get_repository_count() == 1

    result = cache.get_repository(repository["repo_id"])

    assert result["downloads"] == 5000


def test_repository_count(cache):

    cache.save_repository(sample_repository())

    cache.save_repository(
        sample_repository("microsoft/resnet-50")
    )

    assert cache.get_repository_count() == 2


def test_fresh_cache(cache):

    repository = sample_repository()

    cache.save_repository(repository)

    assert cache.is_cache_fresh(repository["repo_id"])


def test_old_cache(cache):

    repository = sample_repository()

    old_timestamp = datetime.now(
        timezone.utc
    ) - timedelta(days=3)

    repository["collected_at"] = old_timestamp.isoformat()

    cache.save_repository(repository)

    assert not cache.is_cache_fresh(
        repository["repo_id"],
        max_age_hours=24
    )


def test_record_failure(cache):

    cache.record_failure(
        "unknown/model",
        ValueError("Repository unavailable"),
        retry_count=2
    )

    failures = cache.get_failures("unknown/model")

    assert len(failures) == 1
    assert failures[0]["error_type"] == "ValueError"
    assert failures[0]["retry_count"] == 2


def test_get_all_repositories(cache):

    cache.save_repository(sample_repository())

    cache.save_repository(
        sample_repository("microsoft/resnet-50")
    )

    repositories = cache.get_all_repositories()

    assert len(repositories) == 2


def test_invalid_repository_record(cache):

    with pytest.raises(ValueError):
        cache.save_repository({"downloads": 100})


def sample_scan_result():

    return {
        "repository": {
            "repo_id": "google-bert/bert-base-uncased"
        },
        "features": {
            "pickle_capable_file_count": 1
        },
        "rule_result": {
            "findings": [
                {"rule_id": "R001"}
            ]
        },
        "risk_result": {
            "risk_score": 20,
            "risk_level": "moderate",
            "total_findings": 1
        },
        "reports": {
            "json": "reports/google-bert_bert-base-uncased.json",
            "csv": "reports/google-bert_bert-base-uncased.csv"
        }
    }


def test_save_scan(cache):

    result = sample_scan_result()

    scan_id = cache.save_scan(
        "google-bert/bert-base-uncased",
        result
    )

    assert scan_id > 0
    assert cache.get_scan_count() == 1


def test_get_scan_history(cache):

    cache.save_scan(
        "google-bert/bert-base-uncased",
        sample_scan_result()
    )

    history = cache.get_scan_history()

    assert len(history) == 1
    assert history[0]["risk_score"] == 20
    assert history[0]["risk_level"] == "moderate"
    assert history[0]["scan_status"] == "success"


def test_repeated_scans_create_separate_records(cache):

    repo_id = "google-bert/bert-base-uncased"

    cache.save_scan(repo_id, sample_scan_result())
    cache.save_scan(repo_id, sample_scan_result())

    assert cache.get_scan_count() == 2
    assert len(cache.get_scan_history(repo_id=repo_id)) == 2


def test_get_scan_by_id(cache):

    scan_id = cache.save_scan(
        "google-bert/bert-base-uncased",
        sample_scan_result()
    )

    scan = cache.get_scan_by_id(scan_id)

    assert scan is not None
    assert scan["result"]["risk_result"]["risk_score"] == 20
    assert "features" in scan["result"]


def test_get_missing_scan(cache):

    assert cache.get_scan_by_id(999) is None


def test_record_scan_failure(cache):

    scan_id = cache.record_scan_failure(
        "unknown/model",
        ValueError("Repository unavailable")
    )

    scan = cache.get_scan_by_id(scan_id)

    assert scan["scan_status"] == "failed"
    assert scan["result"]["error_type"] == "ValueError"


def test_filter_scan_history_by_status(cache):

    cache.save_scan(
        "google-bert/bert-base-uncased",
        sample_scan_result()
    )

    cache.record_scan_failure(
        "unknown/model",
        RuntimeError("API unavailable")
    )

    assert cache.get_scan_count("success") == 1
    assert cache.get_scan_count("failed") == 1


def test_filter_scan_history_by_repository(cache):

    cache.save_scan(
        "google-bert/bert-base-uncased",
        sample_scan_result()
    )

    cache.save_scan(
        "microsoft/resnet-50",
        sample_scan_result()
    )

    history = cache.get_scan_history(
        repo_id="microsoft/resnet-50"
    )

    assert len(history) == 1
    assert history[0]["repo_id"] == "microsoft/resnet-50"


def test_scan_history_limit(cache):

    for _ in range(3):
        cache.save_scan(
            "google-bert/bert-base-uncased",
            sample_scan_result()
        )

    history = cache.get_scan_history(limit=2)

    assert len(history) == 2


def test_invalid_scan_status(cache):

    with pytest.raises(ValueError):
        cache.get_scan_history(status="unknown")


def test_invalid_scan_result(cache):

    with pytest.raises(ValueError):
        cache.save_scan("google-bert/bert-base-uncased", {})


def test_invalid_scan_limit(cache):

    with pytest.raises(ValueError):
        cache.get_scan_history(limit=0)
