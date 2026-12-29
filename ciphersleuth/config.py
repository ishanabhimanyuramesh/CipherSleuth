"""Paths and global limits. Override with environment variables."""
from __future__ import annotations

import os
from pathlib import Path


def home() -> Path:
    """Where the database and workspaces live."""
    return Path(os.environ.get("CIPHERSLEUTH_HOME", Path.cwd() / ".ciphersleuth")).resolve()


def browse_root() -> Path:
    """The only folder tree the web UI may browse or submit from."""
    return Path(os.environ.get("CIPHERSLEUTH_ROOT", Path.cwd())).resolve()


# Ingestion limits for a submitted folder.
MAX_INPUT_FILES = 5000
MAX_INPUT_BYTES = 200 * 1024 * 1024
MAX_UPLOAD_BYTES = 100 * 1024 * 1024

# Archive extraction limits (from the mockup: 200 files, 50 MB, depth 3).
ARCHIVE_MAX_FILES = 200
ARCHIVE_MAX_BYTES = 50 * 1024 * 1024
ARCHIVE_MAX_DEPTH = 3
ARCHIVE_MAX_RATIO = 200

# Whole-investigation limits on derived artifacts.
MAX_DERIVATION_DEPTH = 6
MAX_ARTIFACTS = 1000
MAX_DERIVED_BYTES = 100 * 1024 * 1024
MAX_INVESTIGATION_S = 600

# Content larger than this is not parsed as source or literals.
MAX_PARSE_BYTES = 1024 * 1024
