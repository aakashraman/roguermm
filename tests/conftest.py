import os
from pathlib import Path

import pytest

from tests.builders.hosts import build_host

DATA = Path(__file__).parent / "data"            # public samples: python scripts/fetch_test_samples.py


@pytest.fixture
def kape_host(tmp_path) -> Path:
    """The fictional CTL-FIN-WS07 host in KAPE layout (tmp/C/Windows/...). Returns the --root folder."""
    build_host(tmp_path, layout="kape")
    return tmp_path


def sample(name: str) -> Path:
    p = DATA / name
    if not p.exists():
        pytest.skip(f"public sample {name} missing: run python scripts/fetch_test_samples.py")
    return p


@pytest.fixture(autouse=True)
def _no_banner(monkeypatch):
    monkeypatch.setenv("ROGUERMM_NO_BANNER", "1")
    yield
    os.environ.pop("ROGUERMM_NO_BANNER", None)
