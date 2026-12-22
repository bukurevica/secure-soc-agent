"""Explicit disposable demo storage for pre-existing HTTP contract tests."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.deployment import provision_storage


def legacy_data(test):
    root = Path(test.enterContext(TemporaryDirectory())).resolve()
    provision_storage("legacy_demo", root)
    test.enterContext(patch.dict(os.environ, {
        "ABI_API_PROFILE": "legacy_demo", "ABI_STORAGE_ROOT": str(root),
    }))
    os.environ.pop("ABI_PRINCIPALS_FILE", None)
    return root / "data"
