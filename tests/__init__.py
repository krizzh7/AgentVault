"""pytest configuration: keep the repository's own test markers explicit."""

from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "security: security regression tests")
    config.addinivalue_line("markers", "e2e: end-to-end CLI and demo tests")
