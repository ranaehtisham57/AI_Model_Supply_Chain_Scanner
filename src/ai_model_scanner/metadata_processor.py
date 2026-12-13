
from datetime import datetime, timezone

from ai_model_scanner.input_handler import validate_repo_id


class MetadataProcessor:
    """
    Cleans, validates and standardizes Hugging Face
    repository metadata.
    """

    @staticmethod
    def _clean_string(value):
        """Return a cleaned string or None."""

        if not isinstance(value, str):
            return None

        value = value.strip()

        return value if value else None

    @staticmethod
    def _clean_string_list(values):
        """Clean a list of strings and remove duplicates."""

        if not isinstance(values, (list, tuple)):
            return []

        cleaned = []
        seen = set()

        for value in values:

            if not isinstance(value, str):
                continue

            value = value.strip()

            if value and value not in seen:
                cleaned.append(value)
                seen.add(value)

        return cleaned

    @staticmethod
    def _clean_non_negative_integer(value):
        """Accept only non-negative integers."""

        if isinstance(value, bool):
            return None

        if isinstance(value, int) and value >= 0:
            return value

        return None

    @staticmethod
    def _normalize_datetime(value):
        """Convert a valid date or datetime into ISO format."""

        if value is None:
            return None

        if isinstance(value, datetime):
            parsed = value

        elif isinstance(value, str):

            try:
                parsed = datetime.fromisoformat(
                    value.replace("Z", "+00:00")
                )

            except ValueError:
                return None

        else:
            return None

        return parsed.isoformat()

    def process_repository(self, repository):
        """
        Process one repository metadata record.

        Returns standardized metadata and processing warnings.
        """

        if not isinstance(repository, dict):
            raise TypeError("Repository metadata must be a dictionary.")

        warnings = []

        # 1. Validate repository ID
        repo_id = self._clean_string(repository.get("repo_id"))

        is_valid, message = validate_repo_id(
            repo_id if repo_id is not None else ""
        )

        if not is_valid:
            raise ValueError(f"Invalid repository ID: {message}")

        # 2. Extract publisher and model name
        namespace, model_name = repo_id.split("/", 1)

        publisher = self._clean_string(
            repository.get("publisher")
        )

        if publisher is None:
            publisher = namespace
            warnings.append("Publisher information was missing.")

        # 3. Process dates
        created_at = self._normalize_datetime(
            repository.get("created_at")
        )

        last_modified = self._normalize_datetime(
            repository.get("last_modified")
        )

        if repository.get("created_at") is not None and created_at is None:
            warnings.append("Invalid creation date.")

        if repository.get("last_modified") is not None and last_modified is None:
            warnings.append("Invalid last-modified date.")

        # 4. Process popularity metrics
        downloads = self._clean_non_negative_integer(
            repository.get("downloads")
        )

        likes = self._clean_non_negative_integer(
            repository.get("likes")
        )

        if downloads is None:
            warnings.append("Downloads information is missing or invalid.")

        if likes is None:
            warnings.append("Likes information is missing or invalid.")

        # 5. Process tags and filenames
        tags = self._clean_string_list(
            repository.get("tags")
        )

        files = self._clean_string_list(
            repository.get("files")
        )

        # 6. Preserve security information
        security_status = repository.get("security_status")

        if not isinstance(security_status, dict):
            security_status = {
                "available": False,
                "data": None
            }

        security_status = {
            "available": security_status.get("available") is True,
            "data": security_status.get("data")
        }

        if not security_status["available"]:
            warnings.append("Security status is unavailable.")

        # 7. Build standardized output
        processed = {
            "repo_id": repo_id,
            "publisher": publisher,
            "model_name": model_name,
            "created_at": created_at,
            "last_modified": last_modified,
            "downloads": downloads,
            "likes": likes,
            "tags": tags,
            "files": files,
            "security_status": security_status,
            "collected_at": self._normalize_datetime(
                repository.get("collected_at")
            ),
            "collection_status": repository.get(
                "collection_status", "unknown"
            ),
            "metadata_warnings": warnings,
            "processed_at": datetime.now(
                timezone.utc
            ).isoformat()
        }

        return processed
