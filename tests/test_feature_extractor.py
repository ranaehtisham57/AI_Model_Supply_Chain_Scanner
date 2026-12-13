
import pytest

from ai_model_scanner.feature_extractor import FeatureExtractor


@pytest.fixture
def extractor():
    return FeatureExtractor()


@pytest.fixture
def sample_repository():
    return {
        "repo_id": "google-bert/bert-base-uncased",
        "downloads": 1000,
        "likes": 50,
        "files": [
            "config.json",
            "model.safetensors",
            "pytorch_model.bin",
            "README.md",
            "training_script.py",
            "notebook.ipynb",
            "LICENSE"
        ],
        "security_status": {
            "available": False,
            "data": None
        }
    }


def test_total_file_count(extractor, sample_repository):
    features = extractor.extract_features(sample_repository)

    assert features["total_files"] == 7


def test_pickle_capable_file_detection(
    extractor, sample_repository
):
    features = extractor.extract_features(sample_repository)

    assert features["pickle_capable_file_count"] == 1
    assert "pytorch_model.bin" in features["pickle_capable_files"]


def test_safetensors_detection(extractor, sample_repository):
    features = extractor.extract_features(sample_repository)

    assert features["safetensors_file_count"] == 1
    assert "model.safetensors" in features["safetensors_files"]


def test_script_detection(extractor, sample_repository):
    features = extractor.extract_features(sample_repository)

    assert features["script_file_count"] == 1


def test_notebook_detection(extractor, sample_repository):
    features = extractor.extract_features(sample_repository)

    assert features["notebook_file_count"] == 1


def test_repository_structure_detection(
    extractor, sample_repository
):
    features = extractor.extract_features(sample_repository)

    assert features["has_config_json"] is True
    assert features["has_readme"] is True
    assert features["has_license"] is True


def test_extension_counts(extractor, sample_repository):
    features = extractor.extract_features(sample_repository)

    assert features["extension_counts"][".json"] == 1
    assert features["extension_counts"][".bin"] == 1


def test_duplicate_files_are_removed(
    extractor, sample_repository
):
    sample_repository["files"].append("config.json")

    features = extractor.extract_features(sample_repository)

    assert features["total_files"] == 7


def test_windows_path_normalization(extractor):
    repository = {
        "repo_id": "example/model",
        "files": [
            r"weights\model.safetensors"
        ]
    }

    features = extractor.extract_features(repository)

    assert features["safetensors_file_count"] == 1


def test_invalid_input(extractor):
    with pytest.raises(TypeError):
        extractor.extract_features("invalid")


def test_missing_files(extractor):
    repository = {
        "repo_id": "example/model"
    }

    features = extractor.extract_features(repository)

    assert features["total_files"] == 0
    assert features["pickle_capable_file_count"] == 0
    assert features["safetensors_file_count"] == 0


def test_invalid_repository_id(extractor):
    repository = {
        "repo_id": "",
        "files": []
    }

    with pytest.raises(ValueError):
        extractor.extract_features(repository)
