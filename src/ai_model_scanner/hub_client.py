
import time
import math
import requests
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from huggingface_hub import HfApi
from huggingface_hub.utils import HfHubHTTPError
from requests.exceptions import ConnectionError, Timeout


class HubClient:
    """
    Collects public model repository metadata from Hugging Face.

    This client only retrieves metadata and filenames.
    It never downloads or executes model artifacts.
    """

    def __init__(
        self,
        token=None,
        timeout=20,
        max_retries=3,
        backoff_factor=2
    ):
        if timeout <= 0:
            raise ValueError("Timeout must be greater than zero.")

        if max_retries < 0:
            raise ValueError("Max retries cannot be negative.")

        if backoff_factor < 0:
            raise ValueError("Backoff factor cannot be negative.")

        self.api = HfApi(token=token)
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor

    @staticmethod
    def _get_retry_after(response):
        """Read Retry-After as seconds or an HTTP date."""

        headers = getattr(response, "headers", {}) or {}
        retry_after = headers.get("Retry-After")

        if not retry_after:
            return None

        try:
            delay = float(retry_after)

            if math.isfinite(delay):
                return max(0, delay)

            return None

        except (TypeError, ValueError):
            pass

        try:
            retry_date = parsedate_to_datetime(retry_after)

            if retry_date.tzinfo is None:
                retry_date = retry_date.replace(tzinfo=timezone.utc)

            return max(
                0,
                (retry_date - datetime.now(timezone.utc)).total_seconds()
            )

        except (TypeError, ValueError, OverflowError):
            return None

    def _request_model_info(self, repo_id):
        """
        Retrieve model information with bounded retries.

        Retries:
        - HTTP 429 rate-limit responses.
        - HTTP 5xx server errors.
        - Connection errors and timeouts.
        """

        for attempt in range(self.max_retries + 1):

            try:
                return self.api.model_info(
                    repo_id=repo_id,
                    securityStatus=True,
                    timeout=self.timeout
                )

            except HfHubHTTPError as error:

                response = getattr(error, "response", None)
                status_code = getattr(response, "status_code", None)

                retryable = (
                    status_code == 429
                    or (
                        isinstance(status_code, int)
                        and 500 <= status_code <= 599
                    )
                )

                if not retryable or attempt == self.max_retries:
                    raise

                delay = self._get_retry_after(response)

                if delay is None:
                    delay = self.backoff_factor ** attempt

                time.sleep(delay)

            except (ConnectionError, Timeout):

                if attempt == self.max_retries:
                    raise

                delay = self.backoff_factor ** attempt
                time.sleep(delay)

    @staticmethod
    def _format_datetime(value):
        """Convert datetime values into ISO 8601 strings."""

        if value is None:
            return None

        if isinstance(value, datetime):
            return value.isoformat()

        return str(value)

    def get_model_metadata(self, model_info):
        """Extract normalized metadata from a ModelInfo object."""

        repo_id = model_info.id
        namespace, model_name = repo_id.split("/", 1)

        return {
            "repo_id": repo_id,
            "publisher": getattr(model_info, "author", None) or namespace,
            "model_name": model_name,
            "created_at": self._format_datetime(
                getattr(model_info, "created_at", None)
            ),
            "last_modified": self._format_datetime(
                getattr(model_info, "last_modified", None)
            ),
            "downloads": getattr(model_info, "downloads", None),
            "likes": getattr(model_info, "likes", None),
            "tags": getattr(model_info, "tags", None) or []
        }

    @staticmethod
    def get_model_files(model_info):
        """Extract repository filenames without downloading files."""

        siblings = getattr(model_info, "siblings", None) or []

        return [
            sibling.rfilename
            for sibling in siblings
            if getattr(sibling, "rfilename", None)
        ]

    @staticmethod
    def get_security_info(model_info):
        """
        Extract security information when returned by the Hub.

        Missing information remains unknown.
        """

        security_data = getattr(
            model_info,
            "security_repo_status",
            None
        )

        return {
            "available": security_data is not None,
            "data": security_data
        }

    def get_repository(self, repo_id):
        """Retrieve and normalize repository information."""

        model_info = self._request_model_info(repo_id)

        repository = self.get_model_metadata(model_info)

        repository["files"] = self.get_model_files(model_info)

        repository["security_status"] = self.get_security_info(
            model_info
        )

        repository["collected_at"] = datetime.now(
            timezone.utc
        ).isoformat()

        repository["collection_status"] = "success"

        return repository
