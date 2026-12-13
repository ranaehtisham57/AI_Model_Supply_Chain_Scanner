
import pytest

from src.ai_model_scanner.input_handler import (
    validate_repo_id,
    validate_repo_ids
)


def test_valid_repository_id():
    valid, _ = validate_repo_id("google-bert/bert-base-uncased")
    assert valid is True


def test_missing_namespace():
    valid, _ = validate_repo_id("bert-base-uncased")
    assert valid is False


def test_missing_model_name():
    valid, _ = validate_repo_id("google-bert/")
    assert valid is False


def test_multiple_separators():
    valid, _ = validate_repo_id("google/bert/base")
    assert valid is False


def test_whitespace_rejected():
    valid, _ = validate_repo_id("google bert/model")
    assert valid is False


def test_empty_repository_id():
    valid, _ = validate_repo_id("")
    assert valid is False


def test_duplicate_removal():
    repositories = [
        "google-bert/bert-base-uncased",
        "microsoft/resnet-50",
        "google-bert/bert-base-uncased"
    ]

    result = validate_repo_ids(repositories)

    assert len(result.valid_ids) == 2
    assert len(result.duplicate_ids) == 1


def test_invalid_entries():
    repositories = [
        "google-bert/bert-base-uncased",
        "invalid_repository"
    ]

    result = validate_repo_ids(repositories)

    assert len(result.valid_ids) == 1
    assert len(result.invalid_entries) == 1


def test_non_string_input():
    valid, message = validate_repo_id(123)

    assert valid is False
    assert "string" in message.lower()
