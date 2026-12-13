
import re
from dataclasses import dataclass, field


@dataclass
class InputValidationResult:
    valid_ids: list[str] = field(default_factory=list)
    invalid_entries: list[dict] = field(default_factory=list)
    duplicate_ids: list[str] = field(default_factory=list)


def normalize_repo_id(repo_id: str) -> str:
    """Remove surrounding whitespace from a repository ID."""
    return repo_id.strip()


def validate_repo_id(repo_id: str) -> tuple[bool, str]:
    """
    Validate the basic structure of a Hugging Face model repository ID.

    Returns:
        (True, message) if valid.
        (False, error_message) if invalid.
    """

    if not isinstance(repo_id, str):
        return False, "Repository ID must be a string."

    repo_id = normalize_repo_id(repo_id)

    if not repo_id:
        return False, "Repository ID cannot be empty."

    if len(repo_id) > 96:
        return False, "Repository ID exceeds 96 characters."

    if " " in repo_id or any(char.isspace() for char in repo_id):
        return False, "Whitespace is not allowed."

    if repo_id.count("/") != 1:
        return False, "Repository ID must contain exactly one '/' separator."

    namespace, model_name = repo_id.split("/")

    if not namespace or not model_name:
        return False, "Namespace and model name cannot be empty."

    for component in (namespace, model_name):

        if not re.fullmatch(r"[a-zA-Z0-9._-]+", component):
            return False, "Invalid characters in repository ID."

        if component.startswith(("-", ".")) or component.endswith(("-", ".")):
            return False, "Components cannot start or end with '-' or '.'."

        if "--" in component or ".." in component:
            return False, "Consecutive '--' or '..' are not allowed."

    return True, "Valid repository ID."


def validate_repo_ids(repo_ids: list[str]) -> InputValidationResult:
    """
    Validate a batch of repository IDs.

    Removes exact duplicates while preserving input order.
    """

    result = InputValidationResult()

    if not isinstance(repo_ids, (list, tuple)):
        result.invalid_entries.append({
            "value": repo_ids,
            "reason": "Input must be a list or tuple."
        })
        return result

    seen_ids = set()

    for original_id in repo_ids:

        if not isinstance(original_id, str):
            result.invalid_entries.append({
                "value": original_id,
                "reason": "Repository ID must be a string."
            })
            continue

        repo_id = normalize_repo_id(original_id)

        is_valid, message = validate_repo_id(repo_id)

        if not is_valid:
            result.invalid_entries.append({
                "value": original_id,
                "reason": message
            })
            continue

        if repo_id in seen_ids:
            result.duplicate_ids.append(repo_id)
            continue

        seen_ids.add(repo_id)
        result.valid_ids.append(repo_id)

    return result
