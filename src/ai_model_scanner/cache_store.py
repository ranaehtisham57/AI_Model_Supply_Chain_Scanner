
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


class CacheStore:
    """
    Manages repository metadata, collection failures,
    and persistent security scan history using SQLite.
    """

    def __init__(self, db_path="data/cache/scanner.db"):

        self.db_path = Path(db_path)

        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.initialize_database()

    @contextmanager
    def _connect(self):

        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row

        try:
            yield connection
            connection.commit()

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    @staticmethod
    def _json_serializer(value):
        """Handle common non-JSON-native metadata objects."""

        if isinstance(value, datetime):
            return value.isoformat()

        if hasattr(value, "model_dump"):
            return value.model_dump(mode="json")

        if hasattr(value, "to_dict"):
            return value.to_dict()

        if hasattr(value, "__dict__"):
            return vars(value)

        return str(value)

    def initialize_database(self):
        """Create database tables and indexes if they do not exist."""

        with self._connect() as connection:

            connection.execute("""
                CREATE TABLE IF NOT EXISTS repositories (
                    repo_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    collection_status TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS collection_failures (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repo_id TEXT NOT NULL,
                    error_type TEXT NOT NULL,
                    error_message TEXT,
                    attempted_at TEXT NOT NULL,
                    retry_count INTEGER DEFAULT 0
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_failures_repo_id
                ON collection_failures(repo_id)
            """)

            # Persistent security assessment history.
            connection.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repo_id TEXT NOT NULL,
                    scanned_at TEXT NOT NULL,
                    risk_score INTEGER,
                    risk_level TEXT,
                    total_findings INTEGER,
                    scan_status TEXT NOT NULL,
                    result_payload TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_scan_history_repo_id
                ON scan_history(repo_id)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_scan_history_scanned_at
                ON scan_history(scanned_at DESC)
            """)

    # --------------------------------------------------
    # REPOSITORY CACHE
    # --------------------------------------------------

    def save_repository(self, repository):
        """Insert or update a repository record."""

        repo_id = repository.get("repo_id")

        if not isinstance(repo_id, str) or not repo_id:
            raise ValueError("A valid repo_id is required.")

        collected_at = repository.get("collected_at")

        if not collected_at:
            collected_at = datetime.now(
                timezone.utc
            ).isoformat()

        payload = json.dumps(
            repository,
            default=self._json_serializer
        )

        status = repository.get(
            "collection_status",
            "success"
        )

        with self._connect() as connection:

            connection.execute("""
                INSERT INTO repositories (
                    repo_id,
                    payload,
                    collected_at,
                    collection_status
                )
                VALUES (?, ?, ?, ?)

                ON CONFLICT(repo_id)
                DO UPDATE SET
                    payload = excluded.payload,
                    collected_at = excluded.collected_at,
                    collection_status = excluded.collection_status
            """, (
                repo_id,
                payload,
                collected_at,
                status
            ))

    def get_repository(self, repo_id):

        with self._connect() as connection:

            row = connection.execute("""
                SELECT payload
                FROM repositories
                WHERE repo_id = ?
            """, (repo_id,)).fetchone()

        if row is None:
            return None

        return json.loads(row["payload"])

    def repository_exists(self, repo_id):

        with self._connect() as connection:

            row = connection.execute("""
                SELECT 1
                FROM repositories
                WHERE repo_id = ?
            """, (repo_id,)).fetchone()

        return row is not None

    def is_cache_fresh(self, repo_id, max_age_hours=24):

        repository = self.get_repository(repo_id)

        if repository is None:
            return False

        collected_at = repository.get("collected_at")

        if not collected_at:
            return False

        try:
            timestamp = datetime.fromisoformat(
                collected_at.replace("Z", "+00:00")
            )

            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(
                    tzinfo=timezone.utc
                )

            age = datetime.now(timezone.utc) - timestamp

            return (
                age.total_seconds() >= 0
                and age.total_seconds() < max_age_hours * 3600
            )

        except (ValueError, TypeError):
            return False

    def get_all_repositories(self):

        with self._connect() as connection:

            rows = connection.execute("""
                SELECT payload
                FROM repositories
                ORDER BY repo_id
            """).fetchall()

        return [
            json.loads(row["payload"])
            for row in rows
        ]

    def get_repository_count(self):

        with self._connect() as connection:

            row = connection.execute("""
                SELECT COUNT(*) AS total
                FROM repositories
            """).fetchone()

        return row["total"]

    # --------------------------------------------------
    # COLLECTION FAILURES
    # --------------------------------------------------

    def record_failure(
        self,
        repo_id,
        error,
        retry_count=0
    ):

        with self._connect() as connection:

            connection.execute("""
                INSERT INTO collection_failures (
                    repo_id,
                    error_type,
                    error_message,
                    attempted_at,
                    retry_count
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                repo_id,
                type(error).__name__,
                str(error),
                datetime.now(timezone.utc).isoformat(),
                retry_count
            ))

    def get_failures(self, repo_id=None):

        with self._connect() as connection:

            if repo_id is None:

                rows = connection.execute("""
                    SELECT *
                    FROM collection_failures
                    ORDER BY attempted_at DESC
                """).fetchall()

            else:

                rows = connection.execute("""
                    SELECT *
                    FROM collection_failures
                    WHERE repo_id = ?
                    ORDER BY attempted_at DESC
                """, (repo_id,)).fetchall()

        return [dict(row) for row in rows]

    # --------------------------------------------------
    # SECURITY SCAN HISTORY
    # --------------------------------------------------

    def save_scan(self, repo_id, result):
        """Persist a successful security assessment."""

        if not isinstance(repo_id, str) or not repo_id.strip():
            raise ValueError("A valid repo_id is required.")

        if not isinstance(result, dict):
            raise ValueError("Scan result must be a dictionary.")

        risk = result.get("risk_result")

        if not isinstance(risk, dict):
            raise ValueError("A valid risk_result is required.")

        scanned_at = datetime.now(timezone.utc).isoformat()

        result_payload = json.dumps(
            result,
            default=self._json_serializer
        )

        reports = result.get("reports", {})

        if not isinstance(reports, dict):
            raise ValueError("Reports must be a dictionary.")

        with self._connect() as connection:

            cursor = connection.execute("""
                INSERT INTO scan_history (
                    repo_id,
                    scanned_at,
                    risk_score,
                    risk_level,
                    total_findings,
                    scan_status,
                    result_payload
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                repo_id,
                scanned_at,
                risk.get("risk_score"),
                risk.get("risk_level"),
                risk.get("total_findings"),
                "success",
                result_payload
            ))

            return cursor.lastrowid

    def record_scan_failure(self, repo_id, error):
        """Persist a failed security scan."""

        if not isinstance(repo_id, str) or not repo_id.strip():
            raise ValueError("A valid repo_id is required.")

        failure_result = {
            "error_type": type(error).__name__,
            "error_message": str(error)
        }

        scanned_at = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:

            cursor = connection.execute("""
                INSERT INTO scan_history (
                    repo_id,
                    scanned_at,
                    risk_score,
                    risk_level,
                    total_findings,
                    scan_status,
                    result_payload
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                repo_id,
                scanned_at,
                None,
                None,
                None,
                "failed",
                json.dumps(failure_result)
            ))

            return cursor.lastrowid

    def get_scan_history(
        self,
        repo_id=None,
        status=None,
        limit=None
    ):
        """Retrieve scan history, newest first."""

        query = """
            SELECT
                id,
                repo_id,
                scanned_at,
                risk_score,
                risk_level,
                total_findings,
                scan_status
            FROM scan_history
            WHERE 1 = 1
        """

        parameters = []

        if repo_id is not None:
            query += " AND repo_id = ?"
            parameters.append(repo_id)

        if status is not None:
            if status not in ("success", "failed"):
                raise ValueError("Invalid scan status.")

            query += " AND scan_status = ?"
            parameters.append(status)

        query += " ORDER BY scanned_at DESC, id DESC"

        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
                raise ValueError("Limit must be a positive integer.")

            query += " LIMIT ?"
            parameters.append(limit)

        with self._connect() as connection:

            rows = connection.execute(
                query,
                parameters
            ).fetchall()

        return [dict(row) for row in rows]

    def get_scan_by_id(self, scan_id):
        """Retrieve one complete historical assessment."""

        with self._connect() as connection:

            row = connection.execute("""
                SELECT *
                FROM scan_history
                WHERE id = ?
            """, (scan_id,)).fetchone()

        if row is None:
            return None

        scan = dict(row)

        scan["result"] = json.loads(
            scan.pop("result_payload")
        )

        return scan

    def get_scan_count(self, status=None):
        """Return the number of recorded security scans."""

        if status is not None and status not in ("success", "failed"):
            raise ValueError("Invalid scan status.")

        with self._connect() as connection:

            if status is None:

                row = connection.execute("""
                    SELECT COUNT(*) AS total
                    FROM scan_history
                """).fetchone()

            else:

                row = connection.execute("""
                    SELECT COUNT(*) AS total
                    FROM scan_history
                    WHERE scan_status = ?
                """, (status,)).fetchone()

        return row["total"]
