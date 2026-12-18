"""Timeouts, resource limits and file-classification tables.

The timeout constants are rebound in place by :func:`apply_timeout_scale`.
Anything that reads one after that call must go through ``constants.X`` —
``from .constants import CMD_TIMEOUT`` captures the value at import time
and would silently ignore ``--timeout``."""

from __future__ import annotations


VERSION = "3.6"

BANNER = f"""
╔══════════════════════════════════════════════════════════════╗
║             ▓▓  AD-VAPT ATTACK ENGINE v{VERSION}  ▓▓             ║
║              Phase 2 — ORIENT / DECIDE / ACT                ║
║         Multi-Method · Auto-Cascade · Full Chain            ║
║              ⚠  AUTHORIZED TESTING ONLY                     ║
╚══════════════════════════════════════════════════════════════╝
"""

CMD_TIMEOUT = 120           # 2 min: balanced for slow networks vs hanging

SPRAY_TIMEOUT = 300         # 5 min: allows for domain replication delays

DCSYNC_TIMEOUT = 300        # 5 min: large domains need time

BLOODHOUND_TIMEOUT = 300    # 5 min: complex environment enumeration

LATERAL_TIMEOUT = 60        # 1 min: remote exec should be fast

SHARE_DOWNLOAD_TIMEOUT = 180  # 3 min: reasonable for share enumeration

DEFAULT_TIMEOUT = 90        # 1.5 min: general operations

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB - don't read giant files

MAX_DOWNLOAD_SIZE = 100 * 1024 * 1024  # 100MB - total share downloads

MAX_BOUNDED_SET_SIZE = 5000  # Prevent unbounded memory growth

BINARY_EXTENSIONS = {
    '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.ico', '.tiff', '.webp',
    '.exe', '.dll', '.bin', '.so', '.dylib',
    '.zip', '.gz', '.tar', '.bz2', '.7z', '.rar', '.xz',
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    '.mp3', '.mp4', '.avi', '.mkv', '.wav', '.flac', '.mov',
    '.iso', '.img', '.vmdk', '.ova',
    '.pyc', '.class', '.o', '.obj',
    '.ttf', '.otf', '.woff', '.woff2',
    '.db', '.sqlite', '.mdb',
}

BINARY_MIME_PREFIXES = {
    'image/', 'audio/', 'video/',
    'application/octet-stream', 'application/zip',
    'application/x-executable', 'application/x-sharedlib',
}

SENSITIVE_FILE_PATTERNS = [
    r'password', r'passwd', r'credential', r'cred', r'secret',
    r'backup', r'config', r'\.conf$', r'\.ini$', r'\.cfg$',
    r'\.xml$', r'\.properties$', r'web\.config', r'\.env$',
    r'id_rsa', r'id_dsa', r'id_ecdsa', r'id_ed25519',
    r'\.key$', r'\.pem$', r'\.pfx$', r'\.p12$',
    r'unattend', r'sysprep', r'\.vbs$', r'\.ps1$', r'\.bat$',
    r'groups\.xml', r'scheduledtasks\.xml', r'services\.xml',
    r'datasources\.xml', r'printers\.xml', r'drives\.xml',
    r'ntds\.dit', r'sam$', r'system$', r'security$',
    r'\.kdbx$', r'\.kdb$', r'keepass',
    r'flag', r'proof', r'root\.txt', r'user\.txt',
]

SKIP_SHARES = {
    'IPC$', 'print$', 'ADMIN$', 'C$', 'D$', 'E$',  # System shares
    'prnproc$', 'FAX$',  # Printer shares
}

WORKGROUP_NAMES = {'workgroup', 'workgroup.local', 'localhost'}

def apply_timeout_scale(seconds: int) -> None:
    """Rescale the timeout constants by ``--timeout``.

    ``--timeout`` was declared on the CLI and then never read: every call site
    passed one of the module constants above, so passing a different value did
    nothing at all. Rather than invent a new "override everything" semantic that
    would flatten the per-operation tuning (a 5-minute DCSync and a 1-minute
    lateral exec are deliberately different), the flag is treated as a request
    for a different *general* budget and the specialised constants are scaled by
    the same ratio.

    The default (90) is the module default, so the ratio is 1.0 and nothing
    changes unless the operator passes the flag explicitly.
    """
    global CMD_TIMEOUT, SPRAY_TIMEOUT, DCSYNC_TIMEOUT
    global BLOODHOUND_TIMEOUT, LATERAL_TIMEOUT, SHARE_DOWNLOAD_TIMEOUT
    global DEFAULT_TIMEOUT

    if seconds <= 0 or seconds == DEFAULT_TIMEOUT:
        return

    ratio = seconds / DEFAULT_TIMEOUT
    CMD_TIMEOUT             = max(1, round(CMD_TIMEOUT * ratio))
    SPRAY_TIMEOUT           = max(1, round(SPRAY_TIMEOUT * ratio))
    DCSYNC_TIMEOUT          = max(1, round(DCSYNC_TIMEOUT * ratio))
    BLOODHOUND_TIMEOUT      = max(1, round(BLOODHOUND_TIMEOUT * ratio))
    LATERAL_TIMEOUT         = max(1, round(LATERAL_TIMEOUT * ratio))
    SHARE_DOWNLOAD_TIMEOUT  = max(1, round(SHARE_DOWNLOAD_TIMEOUT * ratio))
    DEFAULT_TIMEOUT         = seconds
