"""Logging, credential redaction, and the process-wide `log` singleton."""

from __future__ import annotations

import os
import re
import sys
import threading

try:
    import fcntl
    HAS_FCNTL = True
except ImportError:  # Windows
    fcntl = None
    HAS_FCNTL = False


class C:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'
    BG_RED = '\033[41m'
    BG_GREEN = '\033[42m'
    BG_YELLOW = '\033[43m'

class Logger:
    def __init__(self, log_file: str = None):
        self.log_file = log_file
        self._lock = threading.Lock()
        if log_file:
            os.makedirs(os.path.dirname(log_file), exist_ok=True)

    def _write(self, msg: str):
        """Thread-safe write with file locking.

        This used to accept ``raw=`` to bypass ANSI stripping and redaction.
        Nothing ever passed it, and it was a live redaction bypass, so it is
        gone — everything written goes through _strip_ansi.
        """
        with self._lock:
            # Atomic console write
            sys.stdout.write(msg + '\n')
            sys.stdout.flush()

            if self.log_file:
                try:
                    with open(self.log_file, 'a') as f:
                        if HAS_FCNTL:
                            # Lock file for atomic write (POSIX only)
                            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                        try:
                            f.write(self._strip_ansi(msg) + '\n')
                            f.flush()
                        finally:
                            if HAS_FCNTL:
                                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                except (IOError, OSError):
                    pass

    @staticmethod
    def _strip_ansi(text: str) -> str:
        """Remove ANSI color codes."""
        return re.sub(r'\033\[[0-9;]*m', '', text)

    @staticmethod
    def _redact_credentials(text: str) -> str:
        """Comprehensive credential redaction."""
        # Redact password flags
        text = re.sub(r"(-p\s+)['\"]?([^'\"\s]+)['\"]?", r"\1[REDACTED]", text)
        text = re.sub(r"(--password[=\s]+)['\"]?([^'\"\s]+)['\"]?", r"\1[REDACTED]", text)
        # key=value spellings. These existed only in recon's weaker
        # sanitize_for_log and were never ported here, so a line like
        # "password=letmein12345" was written to the log — and into
        # PhaseRun.rawOutput — in the clear by both attack phases.
        text = re.sub(r"(\bpassword[=:]\s*)['\"]?([^'\"\s]+)['\"]?", r"\1[REDACTED]", text, flags=re.IGNORECASE)
        text = re.sub(r"(\bpass[=:]\s*)['\"]?([^'\"\s]+)['\"]?", r"\1[REDACTED]", text, flags=re.IGNORECASE)
        
        # Redact user:pass@host and user%pass@host (impacket style).
        #
        # These used to be `([\w.-]+):([^:@\s]{6,})@`, whose character class
        # excluded '@'. A password containing '@' therefore could never match
        # and was written to the log in the clear -- and passwords with '@' are
        # common, and are the impacket house style. The 6-char floor compounded
        # it, so short passwords leaked too.
        #
        # Anchoring on the trailing host is what makes the tighter form safe:
        # the password group is lazy and the tail must look like an IPv4
        # address or a dotted hostname, so ordinary prose containing "x:y@" is
        # not mangled. The length floor is gone as a result -- precision now
        # comes from the host anchor instead of from refusing to match.
        _HOST = r'(?:(?:\d{1,3}\.){3}\d{1,3}|[\w-]+(?:\.[\w-]+)+)'
        text = re.sub(r'([\w.\\-]+)[:%](.+?)@(' + _HOST + r')',
                      r'\1:[REDACTED]@\3', text)

        # -U user%pass (no host)
        text = re.sub(r'(-U\s+["\']?[\w.\\-]+)%([^"\'\s]+)', r'\1%[REDACTED]', text)
        
        # Redact NT hashes (32 hex chars)
        text = re.sub(r'\b[a-fA-F0-9]{32}\b', '[HASH-REDACTED]', text)
        
        # Redact base64 that looks like credentials (only if long enough)
        text = re.sub(r'([A-Za-z0-9+/]{40,}={0,2})', '[BASE64-REDACTED]', text)
        
        return text

    def banner(self, text: str):
        self._write(f"\n{C.CYAN}╔══════════════════════════════════════════════════════════╗{C.RESET}")
        self._write(f"{C.CYAN}║{C.BOLD}{C.WHITE}  {text:^54}  {C.RESET}{C.CYAN}║{C.RESET}")
        self._write(f"{C.CYAN}╚══════════════════════════════════════════════════════════╝{C.RESET}")

    def section(self, text: str):
        self._write(f"\n{C.YELLOW}┌─ {text} {'─' * max(0, 51 - len(text))}┐{C.RESET}")

    def info(self, msg: str):
        safe_msg = self._redact_credentials(msg)
        self._write(f"{C.GREEN}[+]{C.RESET} {safe_msg}")

    def warn(self, msg: str):
        safe_msg = self._redact_credentials(msg)
        self._write(f"{C.YELLOW}[!]{C.RESET} {safe_msg}")

    def error(self, msg: str):
        safe_msg = self._redact_credentials(msg)
        self._write(f"{C.RED}[-]{C.RESET} {safe_msg}")

    def critical(self, msg: str):
        safe_msg = self._redact_credentials(msg)
        self._write(f"{C.BG_RED}{C.WHITE}[CRITICAL]{C.RESET} {C.RED}{C.BOLD}█████ {safe_msg}{C.RESET}")

    def high(self, msg: str):
        safe_msg = self._redact_credentials(msg)
        self._write(f"{C.BG_YELLOW}{C.WHITE}[HIGH    ]{C.RESET} {C.YELLOW}{C.BOLD}████ {safe_msg}{C.RESET}")

    def cmd(self, cmd_str: str):
        safe_cmd = self._redact_credentials(cmd_str)
        self._write(f"\n{C.DIM}$ {safe_cmd}{C.RESET}")

    def result(self, text: str):
        safe_text = self._redact_credentials(text)
        for line in safe_text.strip().split('\n'):
            self._write(f"  {C.DIM}{line}{C.RESET}")

    def skip_prompt(self):
        """Deprecated. Printed "[ s+Enter = skip · q+Enter = quit ]" before
        13 call sites that never read stdin — the chains are fully
        non-interactive, so the prompt was a lie that made the operator think
        they had a say. All call sites have been removed."""
        pass

_log = Logger()

def get_log() -> Logger:
    return _log

def set_log(new_logger: Logger):
    global _log
    _log = new_logger
