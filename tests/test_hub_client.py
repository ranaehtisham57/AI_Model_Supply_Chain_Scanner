
from types import SimpleNamespace
from unittest.mock import Mock

from ai_model_scanner.hub_client import HubClient


def create_mock_model():
    return SimpleNamespace(
        id="google-bert/bert-base-uncased",
        author="google-bert",
        created_at=None,
        last_modified=None,
        downloads=1000,
        likes=50,
        tags=["transformers", "pytorch"],
        siblings=[
            SimpleNamespace(rfilename="config.json"),
            SimpleNamespace(rfilename="model.safetensors"),
            SimpleNamespace(rfilename="README.md")
        ],
        security_repo_status=None
    )


def test_metadata_extraction():
    client = HubClient()
    model = create_mock_model()

    metadata = client.get_model_metadata(model)

    assert metadata["repo_id"] == "google-bert/bert-base-uncased"
    assert metadata["publisher"] == "google-bert"
    assert metadata["downloads"] == 1000
    assert metadata["likes"] == 50


def test_file_extraction():
    client = HubClient()
    model = create_mock_model()

    files = client.get_model_files(model)

    assert len(files) == 3
    assert "model.safetensors" in files


def test_missing_security_information():
    client = HubClient()
    model = create_mock_model()

    security = client.get_security_info(model)

    assert security["available"] is False
    assert security["data"] is None


def test_available_security_information():
    client = HubClient()
    model = create_mock_model()

    model.security_repo_status = {"status": "sample"}

    security = client.get_security_info(model)

    assert security["available"] is True
    assert security["data"]["status"] == "sample"


def test_repository_collection():
    client = HubClient()
    model = create_mock_model()

    client._request_model_info = Mock(return_value=model)

    repository = client.get_repository(
        "google-bert/bert-base-uncased"
    )

    assert repository["collection_status"] == "success"
    assert len(repository["files"]) == 3
    assert "collected_at" in repository

    client._request_model_info.assert_called_once()
