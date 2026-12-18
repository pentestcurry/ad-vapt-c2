"""
Console-encoding tests for `recon.py`.

The engine draws its banner with box-drawing characters (`╔`, `▓`). On a
cp1252 console — the Windows default — those have no encoding, and `print`
raises `UnicodeEncodeError` rather than degrading. Because `recon.main()` prints
the banner *before* `parse_args()`, that killed the process at startup: the
engine was unrunnable on Windows and `recon.py --help` was a traceback.

The phase engines don't have this bug — they parse args first, so `--help` exits
before the banner is ever reached. `test_phase_engines_never_reached_their_banner`
pins that asymmetry, so a future reordering doesn't reintroduce it there.
"""

import io
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _strict_cp1252():
    """A stdout that refuses anything outside cp1252 — a real Windows console.

    Backed by its own BytesIO rather than `sys.stdout.buffer`: wrapping the real
    buffer means the wrapper closes pytest's capture stream the moment it is
    garbage collected, which fails every later test in the session with
    "I/O operation on closed file" rather than anything about recon.
    """
    return io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict",
                            newline="")


def test_banner_survives_a_strict_cp1252_console(recon):
    """The regression itself: banner output on a console that can't encode it.

    The replacement stream is installed on `sys.stdout` because that is what
    `print` binds at call time, and the encoding is forced to `strict` so the
    test fails on the original bug rather than inheriting pytest's own
    (already UTF-8, already lenient) capture stream.
    """
    stream = _strict_cp1252()
    original = sys.stdout
    sys.stdout = stream
    try:
        recon.banner()  # must not raise
        stream.flush()
        out = stream.buffer.getvalue().decode("utf-8", "replace")
    finally:
        sys.stdout = original

    assert out.strip(), "banner produced no output"


def test_use_utf8_console_is_idempotent(recon):
    """Safe to call repeatedly — `main()` and `banner()` both reach it."""
    for _ in range(3):
        recon._use_utf8_console()
    assert sys.stdout.encoding.lower().replace("-", "") in ("utf8",)


def test_use_utf8_console_tolerates_a_bare_stream(recon):
    """A replaced stream with no `reconfigure` must not raise.

    `/api/execute` pipes the child's stdout, and a test or an embedding harness
    may substitute a stream that isn't a `TextIOWrapper`. The guard exists so
    the fix degrades to "no-op" rather than to "new traceback at startup".
    """
    class NoReconfigure:
        encoding = "cp1252"

        def write(self, _):
            return 0

        def flush(self):
            pass

    original = sys.stdout
    sys.stdout = NoReconfigure()
    try:
        recon._use_utf8_console()  # must not raise
    finally:
        sys.stdout = original


@pytest.mark.parametrize("engine", ["recon", "phase2a_initial_exploitation",
                                    "phase2b_post_exploitation"])
def test_engine_help_exits_cleanly(engine):
    """Every engine must answer `--help` rather than crash on its own output.

    Decoded as UTF-8, not with the locale codec. The engines emit UTF-8 by
    design and `app/api/execute/route.ts` reads them with `chunk.toString('utf-8')`,
    so a cp1252 decode here would fail on the banner glyphs and report a
    contract mismatch that the real consumer does not have.
    """
    out = subprocess.run(
        [sys.executable, str(ROOT / f"{engine}.py"), "--help"],
        capture_output=True, timeout=60,
    )
    stdout = out.stdout.decode("utf-8", "replace")
    stderr = out.stderr.decode("utf-8", "replace")
    assert out.returncode == 0, f"{engine} --help exited {out.returncode}:\n{stderr}"
    assert "usage" in stdout.lower(), f"{engine} --help printed no usage:\n{stdout}"


def test_phase_engines_never_reached_their_banner():
    """Why 2a/2b are immune: argparse runs before the banner is *printed*.

    A load-bearing ordering, not an accident. If either phase engine ever prints
    its banner before `parse_args()`, it inherits recon's crash on Windows.

    Matched on the print, not the name: both scripts carry `BANNER` in the
    forwarded-constants frozenset near the top (added by the `ad_vapt` split),
    so a naive `find("BANNER")` finds line 143 and reports a false violation.
    """
    for module in ("phase2a_initial_exploitation", "phase2b_post_exploitation"):
        src = (ROOT / f"{module}.py").read_text(encoding="utf-8")
        parse_at = src.find("parse_args()")
        printed_at = src.find("print(constants.BANNER)")
        assert parse_at != -1, f"{module} no longer calls parse_args()"
        if printed_at != -1:
            assert parse_at < printed_at, (
                f"{module} prints its banner before parse_args() — on a cp1252 "
                f"console that crashes before --help can exit"
            )
