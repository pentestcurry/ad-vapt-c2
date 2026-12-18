"""Subprocess execution: CmdResult, timeouts, process-group teardown."""

from __future__ import annotations

import os
import shlex
import shutil
import signal
import subprocess
from typing import List, Optional

from . import constants

from .log import get_log

from .state import AttackState


class CmdResult(str):
    """Command output that also remembers how the command ended.

    Every runner here returns a plain ``str`` with errors and timeouts encoded
    *into the text* ("[ERROR] ...", "[TIMEOUT] ..."), and callers regex-match
    that text. The failure modes that follow are not subtle:

      * ``if 'SMB signing is not required' in result:`` — on a tool that was
        never installed, ``result`` is "[ERROR] No such file or directory",
        the substring is absent, and the chain concludes the host is *not*
        vulnerable. A missing tool becomes a clean bill of health.
      * The converse: an error string containing the word a parser keys on
        turns into a fabricated positive finding in the engagement report.

    ``returncode`` was checked zero times across both attack phases, so nothing
    distinguished "the tool said no" from "the tool never ran".

    Subclassing ``str`` rather than replacing the return type is deliberate:
    every one of the ~200 existing call sites keeps working byte-for-byte,
    because ``re.search``, ``in``, ``.split`` and ``.strip`` all behave
    exactly as they do on ``str``. Only the places that care about exit status
    need to change, and they opt in by reading ``.ok``.

        result = run_cmd_safe(cmd)
        if not result.ok:
            log.warn(f"skipped, tool failed: {result.failure}")
            return
        if 'SMB signing is not required' in result:
            ...
    """

    __slots__ = ('returncode', 'timed_out', 'error')

    def __new__(cls, text: str, returncode=None, timed_out: bool = False,
                error: Optional[str] = None):
        obj = super().__new__(cls, text)
        obj.returncode = returncode
        obj.timed_out = timed_out
        obj.error = error
        return obj

    @property
    def ok(self) -> bool:
        """True only if the command actually ran and exited zero.

        ``returncode is None`` means the process never started (spawn
        failure), which is not success.
        """
        return self.returncode == 0 and not self.timed_out and self.error is None

    @property
    def failure(self) -> Optional[str]:
        """Short human-readable reason, or None when ok."""
        if self.timed_out:
            return 'timed out'
        if self.error is not None:
            return self.error
        if self.returncode not in (0, None):
            return f'exit {self.returncode}'
        return None

def _kill_process_group(proc, log) -> None:
    """SIGKILL a command and its children, then confirm it actually died.

    run_cmd_safe logged 'Process refused to die - may need manual cleanup'
    while run_cmd_shell dropped the identical situation to a bare ``pass`` —
    same drift, both copies of this file. A silently-surviving impacket child
    keeps running against the DC long after the chain has moved on, so the
    failure is worth surfacing in both.
    """
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, AttributeError, OSError):
        try:
            proc.kill()
        except OSError:
            pass

    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        log.error("Process refused to die - may need manual cleanup")

def run_cmd_safe(cmd: List[str], timeout: int = constants.DEFAULT_TIMEOUT,
                 show: bool = True, env: dict = None) -> CmdResult:
    """
    Execute command safely using subprocess with list arguments.
    NO SHELL INJECTION POSSIBLE.
    """
    log = get_log()
    
    if show:
        # Show redacted command
        safe_cmd = ' '.join(shlex.quote(arg) for arg in cmd)
        log.cmd(safe_cmd)

    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    try:
        proc = subprocess.Popen(
            cmd,  # Pass as list - NO shell=True
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=merged_env,
            preexec_fn=os.setsid if os.name != 'nt' else None
        )
        
        try:
            output, _ = proc.communicate(timeout=timeout)
            result = output.decode('utf-8', errors='replace')
            cmd_result = CmdResult(result, returncode=proc.returncode)
        except subprocess.TimeoutExpired:
            # Kill process group
            _kill_process_group(proc, log)

            result = f"[TIMEOUT] Command timed out after {timeout}s"
            log.warn(f"Command timed out after {timeout}s")
            cmd_result = CmdResult(result, returncode=None, timed_out=True)

        if show and result.strip():
            lines = result.strip().split('\n')
            if len(lines) > 100:
                for line in lines[:50]:
                    log.result(line)
                log.result(f"... ({len(lines) - 100} lines omitted) ...")
                for line in lines[-50]:
                    log.result(line)
            else:
                log.result(result)

        return cmd_result

    except Exception as e:
        err_msg = f"[ERROR] {str(e)}"
        log.error(err_msg)
        return CmdResult(err_msg, returncode=None, error=str(e))

def run_cmd_shell(cmd: str, timeout: int = constants.DEFAULT_TIMEOUT, show: bool = True,
                  env: dict = None) -> CmdResult:
    """
    Execute shell command with redirections (for hashcat, etc).
    USE WITH CAUTION - only for trusted commands.
    """
    log = get_log()
    if show:
        log.cmd(cmd)

    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    try:
        proc = subprocess.Popen(
            cmd,
            shell=True,  # Required for redirections
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=merged_env,
            preexec_fn=os.setsid if os.name != 'nt' else None
        )
        
        try:
            output, _ = proc.communicate(timeout=timeout)
            result = output.decode('utf-8', errors='replace')
            cmd_result = CmdResult(result, returncode=proc.returncode)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc, log)
            result = f"[TIMEOUT] Command timed out after {timeout}s"
            cmd_result = CmdResult(result, returncode=None, timed_out=True)

        if show and result.strip():
            log.result(result)
        
        return cmd_result

    except Exception as e:
        err_msg = f"[ERROR] {str(e)}"
        log.error(err_msg)
        return CmdResult(err_msg, returncode=None, error=str(e))

def run_cmd(cmd: str, timeout: int = constants.DEFAULT_TIMEOUT, show: bool = True,
            env: dict = None) -> CmdResult:
    """
    Legacy wrapper - tries safe mode first, falls back to shell if needed.
    """
    # Check if command needs shell (has redirections)
    if any(char in cmd for char in ['>', '<', '|', '&&', '||', ';', '2>&1']):
        return run_cmd_shell(cmd, timeout=timeout, show=show, env=env)
    
    # Try safe mode
    try:
        cmd_list = shlex.split(cmd)
        return run_cmd_safe(cmd_list, timeout=timeout, show=show, env=env)
    except ValueError:
        # Parsing failed, use shell
        return run_cmd_shell(cmd, timeout=timeout, show=show, env=env)

def run_impacket_safe(state: AttackState, tool: str, args: List[str],
                      timeout: int = constants.DEFAULT_TIMEOUT, show: bool = True) -> CmdResult:
    """Execute Impacket tool safely with list arguments."""
    venv = state.impacket_venv
    
    if not venv:
        # Tool in PATH
        cmd = [tool] + args
        return run_cmd_safe(cmd, timeout=timeout, show=show)

    python = os.path.join(venv, "bin", "python3")
    tool_path = os.path.join(venv, "bin", tool)

    if not os.path.isfile(tool_path):
        alt = tool_path.replace('.py', '')
        if os.path.isfile(alt):
            tool_path = alt
        else:
            # Fallback to PATH
            cmd = [tool] + args
            return run_cmd_safe(cmd, timeout=timeout, show=show)

    cmd = [python, tool_path] + args
    return run_cmd_safe(cmd, timeout=timeout, show=show)

def check_tool(tool_name: str) -> bool:
    """Check if a tool is available in PATH.

    Uses shutil.which rather than shelling out to `which`. The old version ran
    `which <tool>` through run_cmd and treated empty stdout as "not installed" —
    but `which` exits 127 with empty stdout when *it* is missing, so this
    reported False for every tool on any host without `which` (including all of
    Windows). shutil.which is a direct lookup: no subprocess, no shell.
    """
    return shutil.which(tool_name) is not None
