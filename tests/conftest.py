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


@pytest.fixture(scope="session", autouse=True)
def _virtual_executables():
    """Builders keep executables in memory (Defender quarantines placeholders on disk): index them with the rest.
    Session scope, so module-scoped fixtures that load evidence see them too."""
    from roguermm.artifacts import files
    from tests.builders import virtual_files
    real = files.index_files

    def index_files(ev, paths, rel_of):
        n = real(ev, paths, rel_of)
        extra = virtual_files.entries(paths.system_root, rel_of)
        ev.files += extra
        return n + len(extra)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(files, "index_files", index_files)
        yield


@pytest.fixture(autouse=True)
def _no_banner(monkeypatch):
    monkeypatch.setenv("ROGUERMM_NO_BANNER", "1")
    yield
    os.environ.pop("ROGUERMM_NO_BANNER", None)


@pytest.fixture
def rich_host(tmp_path) -> Path:
    """CTL-FIN-WS07 with program folders, vendor logs, lure, tooling, Amcache, Prefetch, a hidden task."""
    from tests.builders.rich_host import build_rich_host
    build_rich_host(tmp_path, layout="kape")
    return tmp_path


def load_all(root):
    """Load evidence the way `roguermm triage` does (all wanted events, vendor providers)."""
    from roguermm import catalog
    from roguermm.loader import default_want, load
    ev, _paths = load(str(root), want=default_want([rx for t in catalog.tools() for rx in t.provider_regexes]))
    return ev
