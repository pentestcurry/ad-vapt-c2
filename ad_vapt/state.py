"""Data model: bounded sets, credentials, host records, attack state."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Flag, auto
from typing import Dict, List, Optional, Set

from . import constants


class BoundedSet:
    """
    Set with maximum size using LRU eviction.
    BUG FIX: eviction now emits a stderr warning so callers know an item was
    silently dropped. For security-critical sets (failed_creds) this prevents
    re-attempting a locked-out account.
    """
    def __init__(self, maxsize=constants.MAX_BOUNDED_SET_SIZE, name: str = ""):
        self._dict = OrderedDict()
        self.maxsize = maxsize
        self.name = name
        self._eviction_count = 0

    def add(self, item):
        if item in self._dict:
            self._dict.move_to_end(item)
        else:
            self._dict[item] = None
            if len(self._dict) > self.maxsize:
                self._dict.popitem(last=False)
                self._eviction_count += 1
                import sys as _sys
                label = f"[{self.name}] " if self.name else ""
                _sys.stderr.write(
                    f"[BoundedSet WARN] {label}LRU eviction #{self._eviction_count} "
                    f"(maxsize={self.maxsize}). "
                    f"If this is failed_creds, account lockout risk!\n"
                )

    def __contains__(self, item):
        return item in self._dict

    def discard(self, item):
        self._dict.pop(item, None)

    def __len__(self):
        return len(self._dict)

@dataclass
class Credential:
    username: str
    password: str = ""
    nthash: str = ""
    source: str = ""
    domain: str = ""
    is_da: bool = False
    is_machine: bool = False
    verified: bool = False
    asrep_only: bool = False  # NEW: Flag for AS-REP roastable accounts
    failed_tools: Set[str] = field(default_factory=set)

    @property
    def has_password(self) -> bool:
        return bool(self.password)

    @property
    def has_hash(self) -> bool:
        return bool(self.nthash)

    @property
    def display(self) -> str:
        """Safe display without revealing full credentials."""
        if self.has_password:
            return f"{self.username}:[PASSWORD]"
        elif self.has_hash:
            return f"{self.username}:[HASH]"
        return self.username
    
    @property
    def is_usable_for_auth(self) -> bool:
        """Check if credential can be used for normal authentication."""
        if self.asrep_only:
            return False
        if self.is_machine and not self.has_hash:
            return False
        return self.has_password or self.has_hash

    def __hash__(self):
        return hash((self.username.lower(), self.password, self.nthash))

    def __eq__(self, other):
        if not isinstance(other, Credential):
            return False
        return (self.username.lower() == other.username.lower() and
                self.password == other.password and
                self.nthash == other.nthash)

class SharePermission(Flag):
    """Enumeration for share permissions."""
    NONE = 0
    READ = auto()
    WRITE = auto()

@dataclass
class HostInfo:
    ip: str
    hostname: str = ""
    os_info: str = ""
    os_type: str = "unknown"
    domain: str = ""
    ports: List[int] = field(default_factory=list)
    services: Dict[int, str] = field(default_factory=dict)
    smb: bool = False
    ssh: bool = False
    winrm: bool = False
    rdp: bool = False
    ftp: bool = False
    mssql: bool = False
    web: bool = False
    ldap: bool = False
    kerberos: bool = False
    is_dc: bool = False
    signing_required: bool = True
    null_auth: bool = False
    smb_shares: List[Dict] = field(default_factory=list)

    def __hash__(self):
        return hash(self.ip)

    def __eq__(self, other):
        if not isinstance(other, HostInfo):
            return False
        return self.ip == other.ip

@dataclass
class AttackState:
    credentials: List[Credential] = field(default_factory=list)
    da_users: List[str] = field(default_factory=list)
    krbtgt_hash: str = ""
    domain_sid: str = ""
    hosts: List[HostInfo] = field(default_factory=list)
    dc_ip: str = ""
    dc_hostname: str = ""
    domain: str = ""
    netbios_domain: str = ""  # Track NetBIOS name separately
    attacker_ip: str = ""
    attacker_iface: str = "tun0"
    processed_shares: BoundedSet = field(default_factory=lambda: BoundedSet(name="processed_shares"))
    downloaded_files: BoundedSet = field(default_factory=lambda: BoundedSet(name="downloaded_files"))
    kerberoast_done: Set[str] = field(default_factory=set)
    dcsync_done: Set[str] = field(default_factory=set)
    spray_passwords_tried: Set[str] = field(default_factory=set)
    failed_tool_combos: BoundedSet = field(default_factory=lambda: BoundedSet(name="failed_tool_combos"))
    # failed_creds doubled in size — eviction here risks re-trying a locked account
    failed_creds: BoundedSet = field(default_factory=lambda: BoundedSet(
        maxsize=constants.MAX_BOUNDED_SET_SIZE * 2, name="failed_creds_LOCKOUT_RISK"))
    shells_obtained: List[Dict] = field(default_factory=list)
    cascade_round: int = 0
    max_cascade: int = 5
    recon_dir: str = ""
    attack_dir: str = ""
    impacket_venv: str = ""
    lockout_threshold: int = 0
    lockout_duration: int = 0
    safe_spray_count: int = 1
    maq: int = -1
    relay_targets: List[str] = field(default_factory=list)
    domain_users: List[str] = field(default_factory=list)
    total_downloaded_bytes: int = 0  # Track total downloads

    def get_smb_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.smb]

    def get_ssh_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.ssh]

    def get_winrm_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.winrm]

    def get_rdp_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.rdp]

    def get_ftp_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.ftp]

    def get_mssql_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.mssql]

    def get_web_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.web]

    def get_windows_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.os_type == "windows"]

    def get_linux_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.os_type == "linux"]

    def get_password_creds(self) -> List[Credential]:
        """Get usable password credentials (excluding AS-REP only)."""
        return [c for c in self.credentials if c.has_password and not c.is_machine and c.is_usable_for_auth]

    def get_hash_creds(self) -> List[Credential]:
        return [c for c in self.credentials if c.has_hash and not c.is_machine]

    def get_da_creds(self) -> List[Credential]:
        return [c for c in self.credentials if c.is_da]

    def add_credential(self, cred: Credential) -> bool:
        """Add or update credential. Returns True if new/updated."""
        for existing in self.credentials:
            if existing.username.lower() == cred.username.lower():
                updated = False
                if cred.has_password and not existing.has_password:
                    existing.password = cred.password
                    existing.source = cred.source
                    updated = True
                if cred.has_hash and not existing.has_hash:
                    existing.nthash = cred.nthash
                    updated = True
                if cred.is_da:
                    existing.is_da = True
                if cred.domain and not existing.domain:
                    existing.domain = cred.domain
                if cred.verified:
                    existing.verified = True
                if cred.asrep_only:
                    existing.asrep_only = True
                return updated
        self.credentials.append(cred)
        return True

    def get_best_cred(self) -> Optional[Credential]:
        """Get most privileged working credential (excluding AS-REP only)."""
        # Priority 1: DA with password (verified, usable)
        for c in self.credentials:
            if c.is_da and c.has_password and c.verified and c.is_usable_for_auth:
                return c
        # Priority 2: DA with hash
        for c in self.credentials:
            if c.is_da and c.has_hash:
                return c
        # Priority 3: Domain user with password (verified, usable)
        for c in self.credentials:
            if c.has_password and c.verified and c.is_usable_for_auth and c.domain:
                return c
        # Priority 4: Any verified password (usable)
        for c in self.credentials:
            if c.has_password and c.verified and c.is_usable_for_auth:
                return c
        # Priority 5: Domain user with password (unverified but usable)
        for c in self.credentials:
            if c.has_password and c.is_usable_for_auth and c.domain:
                return c
        # Priority 6: Any usable password
        for c in self.credentials:
            if c.has_password and c.is_usable_for_auth:
                return c
        return None

    def get_correct_domain(self) -> str:
        """Get the correct DNS domain name (not NetBIOS)."""
        if self.domain and self.domain.lower() not in constants.WORKGROUP_NAMES:
            return self.domain
        return ""
