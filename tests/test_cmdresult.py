"""CmdResult — the exit-status channel that did not exist before.

`returncode` was checked zero times across both attack phases. Every runner
returned a bare `str` with failures encoded as text ("[ERROR] ...",
"[TIMEOUT] ..."), and callers regex-matched that text. The consequence is
silent: a tool that never ran is indistinguishable from a tool that ran and
reported nothing, so chains conclude "not vulnerable" and the engagement
report records a clean result.
"""

import subprocess
import sys

import pytest


def test_is_a_str_subclass(phase2a):
    """The whole design rests on this.

    ~200 existing call sites do `re.search(...)`, `x in result`, `.split()`,
    `.strip()` on the return value. Replacing `str` with a real result object
    would have meant touching all of them; subclassing means none of them
    change and the status is simply available to callers that opt in.
    """
    r = phase2a.CmdResult("hello world", returncode=0)
    assert isinstance(r, str)
    assert r.upper() == "HELLO WORLD"
    assert "world" in r
    assert r.split() == ["hello", "world"]


def test_ok_requires_zero_exit(phase2a):
    assert phase2a.CmdResult("out", returncode=0).ok
    assert not phase2a.CmdResult("out", returncode=1).ok
    assert not phase2a.CmdResult("out", returncode=127).ok


def test_never_started_is_not_ok(phase2a):
    """returncode None means the process did not run.

    Treating that as success would be the exact bug CmdResult exists to fix.
    """
    assert not phase2a.CmdResult("[ERROR] not found", returncode=None).ok


def test_timeout_and_error_are_not_ok(phase2a):
    assert not phase2a.CmdResult("", timed_out=True).ok
    assert not phase2a.CmdResult("[ERROR] boom", error="boom").ok


def test_failure_explains_why(phase2a):
    assert phase2a.CmdResult("", timed_out=True).failure == "timed out"
    assert phase2a.CmdResult("", error="boom").failure == "boom"
    assert phase2a.CmdResult("", returncode=2).failure == "exit 2"
    assert phase2a.CmdResult("fine", returncode=0).failure is None


# ── Against real processes ───────────────────────────────────────────────

@pytest.mark.parametrize("mod_name", ["phase2a", "phase2b"])
def test_successful_command_is_ok(request, phase2a, phase2b, mod_name):
    mod = phase2a if mod_name == "phase2a" else phase2b
    result = mod.run_cmd_safe([sys.executable, "-c", "print('hello')"], show=False)
    assert result.ok
    assert "hello" in result


@pytest.mark.parametrize("mod_name", ["phase2a", "phase2b"])
def test_failing_command_is_not_ok(request, phase2a, phase2b, mod_name):
    """The core regression: a non-zero exit must be distinguishable."""
    mod = phase2a if mod_name == "phase2a" else phase2b
    result = mod.run_cmd_safe([sys.executable, "-c", "import sys; sys.exit(3)"], show=False)
    assert not result.ok
    assert result.returncode == 3


@pytest.mark.parametrize("mod_name", ["phase2a", "phase2b"])
def test_missing_binary_is_not_ok(request, phase2a, phase2b, mod_name):
    """A tool that is not installed must never look like a clean result.

    This is the case that produced "host is not vulnerable" conclusions.
    """
    mod = phase2a if mod_name == "phase2a" else phase2b
    result = mod.run_cmd_safe(["definitely-not-a-real-binary-xyz"], show=False)
    assert not result.ok
    assert result.error is not None


@pytest.mark.parametrize("mod_name", ["phase2a", "phase2b"])
def test_timeout_is_not_ok(request, phase2a, phase2b, mod_name):
    mod = phase2a if mod_name == "phase2a" else phase2b
    result = mod.run_cmd_safe(
        [sys.executable, "-c", "import time; time.sleep(30)"], timeout=1, show=False
    )
    assert result.timed_out
    assert not result.ok
    assert "TIMEOUT" in result  # legacy text preserved for existing parsers


def test_shell_variant_also_reports_status(phase2a):
    ok = phase2a.run_cmd_shell("echo hi", show=False)
    assert ok.ok and "hi" in ok

    bad = phase2a.run_cmd_shell("exit 4", show=False)
    assert not bad.ok and bad.returncode == 4


def test_both_runners_log_refused_to_die(phase2a):
    """The two runners had drifted: run_cmd_safe logged 'Process refused to
    die', run_cmd_shell dropped the identical case to a bare `pass`. A
    surviving impacket child keeps hammering the DC after the chain moved on,
    so both now share _kill_process_group."""
    assert hasattr(phase2a, "_kill_process_group")
    assert hasattr(phase2b_of(phase2a), "_kill_process_group")


def phase2b_of(phase2a):
    import phase2b_post_exploitation
    return phase2b_post_exploitation


def test_recon_run_cmd_reports_status(recon):
    ok = recon.run_cmd(f'"{sys.executable}" -c "print(1)"', quiet=True)
    assert ok.ok

    bad = recon.run_cmd(f'"{sys.executable}" -c "import sys; sys.exit(5)"', quiet=True)
    assert not bad.ok and bad.returncode == 5


def test_recon_no_unreachable_called_process_error_branch(recon):
    """subprocess.run defaults to check=False, so CalledProcessError never
    fires — the old handler was dead code that implied a safety net."""
    import inspect
    handlers = [
        line.strip()
        for line in inspect.getsource(recon.run_cmd).split("\n")
        if line.strip().startswith("except ")
    ]
    assert not any("CalledProcessError" in h for h in handlers), handlers


# ── check_tool ───────────────────────────────────────────────────────────

def test_check_tool_uses_shutil_which(phase2a):
    """It used to shell out to `which` and treat empty stdout as absent —
    but `which` exits 127 with empty stdout when *it* is missing, so on any
    host without `which` (all of Windows) every tool reported absent."""
    assert phase2a.check_tool("python") in (True, False)  # must not raise
    assert phase2a.check_tool("definitely-not-real-xyz-abc") is False
    assert phase2b_of(phase2a).check_tool("definitely-not-real-xyz-abc") is False
