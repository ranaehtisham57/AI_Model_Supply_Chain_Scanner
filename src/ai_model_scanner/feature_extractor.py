
from pathlib import PurePosixPath


class FeatureExtractor:
    """
    Extracts security-relevant features from processed
    Hugging Face repository metadata.

    This module analyzes metadata and filenames only.
    It never downloads, opens, or executes model artifacts.
    """

    # Formats that may involve pickle-based serialization.
    # Their presence is an indicator, not proof of maliciousness.
    PICKLE_CAPABLE_EXTENSIONS = {
        ".pkl",
        ".pickle",
        ".joblib",
        ".pt",
        ".pth",
        ".ckpt",
        ".bin"
    }

    SAFE_TENSOR_EXTENSIONS = {
        ".safetensors"
    }

    OTHER_MODEL_EXTENSIONS = {
        ".onnx",
        ".gguf",
        ".tflite"
    }

    SCRIPT_EXTENSIONS = {
        ".py",
        ".sh",
        ".bat",
        ".ps1"
    }

    NOTEBOOK_EXTENSIONS = {
        ".ipynb"
    }

    def extract_features(self, repository):
        """
        Extract features from one processed repository.

        Returns a dictionary of measurable repository indicators.
        """

        if not isinstance(repository, dict):
            raise TypeError("Repository metadata must be a dictionary.")

        repo_id = repository.get("repo_id")

        if not isinstance(repo_id, str) or not repo_id.strip():
            raise ValueError("A valid repository ID is required.")

        files = repository.get("files", [])

        if not isinstance(files, (list, tuple)):
            files = []

        # Normalize filenames and remove duplicates.
        normalized_files = []
        seen = set()

        for filename in files:

            if not isinstance(filename, str):
                continue

            filename = filename.strip().replace("\\", "/")

            if not filename or filename in seen:
                continue

            normalized_files.append(filename)
            seen.add(filename)

        # Extract extensions.
        extension_counts = {}

        for filename in normalized_files:

            extension = PurePosixPath(filename).suffix.lower()

            if extension:
                extension_counts[extension] = (
                    extension_counts.get(extension, 0) + 1
                )

        extensions = sorted(extension_counts.keys())

        # Categorize files by serialization format.
        pickle_capable_files = []
        safetensors_files = []
        other_model_files = []
        script_files = []
        notebook_files = []

        for filename in normalized_files:

            extension = PurePosixPath(filename).suffix.lower()

            if extension in self.PICKLE_CAPABLE_EXTENSIONS:
                pickle_capable_files.append(filename)

            if extension in self.SAFE_TENSOR_EXTENSIONS:
                safetensors_files.append(filename)

            if extension in self.OTHER_MODEL_EXTENSIONS:
                other_model_files.append(filename)

            if extension in self.SCRIPT_EXTENSIONS:
                script_files.append(filename)

            if extension in self.NOTEBOOK_EXTENSIONS:
                notebook_files.append(filename)

        # Check for important repository files.
        basenames = {
            PurePosixPath(filename).name.lower()
            for filename in normalized_files
        }

        has_config = "config.json" in basenames

        has_readme = any(
            name.startswith("readme.")
            or name == "readme"
            for name in basenames
        )

        has_license = any(
            name == "license"
            or name.startswith("license.")
            or name == "copying"
            or name.startswith("copying.")
            for name in basenames
        )

        # Build extracted features.
        features = {
            "repo_id": repo_id,

            # Repository file statistics
            "total_files": len(normalized_files),
            "extensions": extensions,
            "extension_counts": extension_counts,

            # Serialization indicators
            "pickle_capable_files": pickle_capable_files,
            "pickle_capable_file_count": len(pickle_capable_files),

            "safetensors_files": safetensors_files,
            "safetensors_file_count": len(safetensors_files),

            "other_model_files": other_model_files,
            "other_model_file_count": len(other_model_files),

            # Code and notebook indicators
            "script_files": script_files,
            "script_file_count": len(script_files),

            "notebook_files": notebook_files,
            "notebook_file_count": len(notebook_files),

            # Repository structure
            "has_config_json": has_config,
            "has_readme": has_readme,
            "has_license": has_license,

            # Original popularity metrics
            "downloads": repository.get("downloads"),
            "likes": repository.get("likes"),

            # Preserve security information
            "security_status": repository.get(
                "security_status",
                {"available": False, "data": None}
            )
        }

        return features
