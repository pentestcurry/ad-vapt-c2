"""The engines must be importable on every platform the dashboard runs on.

This is the cheapest possible regression test and it has already caught a real
one: `import fcntl` sat at module top level in both attack phases, and fcntl
does not exist on Windows. The scripts were not merely un-runnable there, they
could not be parsed-and-bound by anything that wanted to reuse their
functions — which is exactly what the test suite does.
"""

import importlib
import sys

import pytest

ENGINES = [
    "recon",
    "phase2a_initial_exploitation",
    "phase2b_post_exploitation",
]


@pytest.mark.parametrize("name", ENGINES)
def test_engine_imports(name):
    mod = importlib.import_module(name)
    assert mod is not None


@pytest.mark.parametrize("name", ENGINES)
def test_no_posix_only_import_at_module_scope(name):
    """`fcntl` must be guarded, not imported outright.

    A bare `import fcntl` anywhere at module scope is a latent Windows
    breakage even if the current call sites happen to be inside a branch.
    """
    mod = importlib.import_module(name)
    source_path = getattr(mod, "__file__", None)
    if source_path is None:
        pytest.skip(f"{name} has no __file__ (namespace package)")

    with open(source_path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            stripped = line.strip()
            if not stripped.startswith("import fcntl") and not stripped.startswith("import termios"):
                continue
            # A guarded import is preceded by a try: on an earlier line.
            # Walk back over the comment/blank lines to find it.
            probe = lineno - 2
            while probe >= 0:
                prior = open(source_path, encoding="utf-8").read().split("\n")[probe].strip()
                if prior and not prior.startswith("#"):
                    break
                probe -= 1
            else:
                continue
            assert prior == "try:", (
                f"{name}:{lineno} imports {stripped!r} unguarded — "
                f"not available on Windows"
            )


def test_logger_has_no_raw_bypass(phase2a):
    """Logger._write used to take raw= to skip redaction.

    It had zero callers, but it was a live redaction bypass sitting in the
    logging path of a tool whose entire job is handling credentials.
    """
    import inspect

    sig = inspect.signature(phase2a.Logger._write)
    assert "raw" not in sig.parameters


def test_skip_prompt_is_inert(phase2a, phase2b):
    """The chains are non-interactive; the prompt was a lie.

    It printed "[ s+Enter = skip · q+Enter = quit ]" before 13 call sites
    that never read stdin, implying operator control that did not exist.
    """
    for mod in (phase2a, phase2b):
        assert mod.Logger().skip_prompt() is None
