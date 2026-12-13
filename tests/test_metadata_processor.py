
import pytest

from ai_model_scanner.metadata_processor import MetadataProcessor


@pytest.fixture
def processor():
    return MetadataProcessor()


@pytest.fixture
def sample_repository():
    return {
        "repo_id": "google-bert/bert-base-uncased",
        "publisher": " google-bert ",
        "model_name": "bert-base-uncased",
        "created_at": "2025-01-01T10:00:00Z",
        "last_modified": "2025-02-01T10:00:00Z",
        "downloads": 1000,
        "likes": 50,
        "tags": ["pytorch", "transformers", "pytorch"],
        "files": [
            "config.json",
            "model.safetensors",
            "config.json"
        ],
        "security_status": {
            "available": False,
            "data": None
        },
        "collected_at": "2025-02-01T12:00:00Z",
        "collection_status": "success"
    }


def test_process_valid_repository(
    processor, sample_repository
):
    result = processor.process_repository(sample_repository)

    assert result["repo_id"] == "google-bert/bert-base-uncased"
    assert result["publisher"] == "google-bert"
    assert result["downloads"] == 1000
    assert result["likes"] == 50


def test_remove_duplicate_tags(
    processor, sample_repository
):
    result = processor.process_repository(sample_repository)

    assert result["tags"] == ["pytorch", "transformers"]


def test_remove_duplicate_files(
    processor, sample_repository
):
    result = processor.process_repository(sample_repository)

    assert result["files"] == [
        "config.json",
        "model.safetensors"
    ]


def test_invalid_repository_id(processor):
    repository = {"repo_id": "invalid-repository"}

    with pytest.raises(ValueError):
        processor.process_repository(repository)


def test_missing_security_information(processor):
    repository = {
        "repo_id": "google-bert/test-model"
    }

    result = processor.process_repository(repository)

    assert result["security_status"]["available"] is False
    assert result["security_status"]["data"] is None


def test_invalid_popularity_metrics(
    processor, sample_repository
):
    sample_repository["downloads"] = -100
    sample_repository["likes"] = "unknown"

    result = processor.process_repository(sample_repository)

    assert result["downloads"] is None
    assert result["likes"] is None


def test_invalid_dates(
    processor, sample_repository
):
    sample_repository["created_at"] = "not-a-date"

    result = processor.process_repository(sample_repository)

    assert result["created_at"] is None
    assert "Invalid creation date." in result["metadata_warnings"]


def test_missing_publisher(
    processor, sample_repository
):
    sample_repository["publisher"] = None

    result = processor.process_repository(sample_repository)

    assert result["publisher"] == "google-bert"


def test_non_dictionary_input(processor):
    with pytest.raises(TypeError):
        processor.process_repository("invalid input")
