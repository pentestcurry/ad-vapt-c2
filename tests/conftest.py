"""Shared fixtures.

The three engines are top-level scripts, not an installable package, so the
project root goes on sys.path rather than importing `ad_vapt`. That has to
happen before any test module imports them, hence this conftest.
"""

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture(scope="session")
def phase2a():
    """phase2a_initial_exploitation, imported once.

    Importing is itself a test: the module used to `import fcntl` at top level,
    which is POSIX-only, so the scripts could not even be imported on Windows.
    """
    import phase2a_initial_exploitation as mod
    return mod


@pytest.fixture(scope="session")
def phase2b():
    import phase2b_post_exploitation as mod
    return mod


@pytest.fixture(scope="session")
def recon():
    import recon as mod
    return mod
