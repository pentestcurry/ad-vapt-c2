"""Filesystem, path and auth-argument helpers."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Dict, List

from .log import get_log

from .runner import run_cmd

from .state import AttackState, Credential, SharePermission


# Module-private: these are implementation detail of the validators below, not
# part of the package surface the entry scripts re-export.
_IFACE_RE = re.compile(r'^[A-Za-z0-9_.:@-]{1,15}$')


def validate_iface(iface: str) -> str:
    """Return ``iface`` if it is a plausible interface name, else raise.

    This is a security boundary, not a formatting nicety. ``get_attacker_ip``
    interpolates the interface into a shell command, and ``runner.run_cmd``
    auto-escalates to ``shell=True`` the moment it sees a ``|`` — so an
    attacker-controlled ``--iface`` containing ``tun0; touch /tmp/x #`` was
    executed by a shell. This was confirmed by execution, not inferred.

    Rejecting is the right failure: the caller already handles a bad interface by
    falling back to the next one in its list, and ultimately to 127.0.0.1.
    """
    # A Linux interface name may contain letters, digits, and these separators. It
    # may not contain whitespace, quotes, or any shell metacharacter, and it is
    # capped so a multi-kilobyte "interface name" cannot be used to push arguments.
    if not isinstance(iface, str):
        raise ValueError(f"interface name must be a string, got {type(iface).__name__}")
    if not _IFACE_RE.match(iface):
        raise ValueError(f"invalid interface name: {iface!r}")
    return iface


# Dotted-quad only. Hostnames and IPv6 are not accepted here because every call
# site interpolates the value directly into a URL; keeping this to IPv4 keeps the
# set of things that can be smuggled past a scheme boundary very small.
_IPV4_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')


def validate_ip(ip: str) -> str:
    """Return ``ip`` if it is a dotted-quad IPv4 literal, else raise.

    ``hosts.json`` is recon output, but recon output is still attacker-influenced
    whenever the scanned network can answer with a crafted record — and the value
    lands in URLs and, in one place, in a shell command. Each octet is range-checked
    as well as shape-checked, so ``999.999.999.999`` is rejected rather than passed
    through to a tool that would treat it as a hostname.
    """
    if not isinstance(ip, str) or not _IPV4_RE.match(ip):
        raise ValueError(f"invalid IPv4 address: {ip!r}")
    if any(int(octet) > 255 for octet in ip.split('.')):
        raise ValueError(f"IPv4 octet out of range: {ip!r}")
    return ip


def _parse_services(raw) -> Dict[int, str]:
    """Normalize recon's hosts.json ``services`` field to {port: name}.

    JSON object keys are always strings, so this is where the int() coercion
    belongs. Anything unexpected (missing key, list instead of dict, non-numeric
    key) yields an empty mapping rather than aborting the whole host load.
    """
    if not isinstance(raw, dict):
        return {}
    out: Dict[int, str] = {}
    for key, value in raw.items():
        try:
            out[int(key)] = str(value)
        except (TypeError, ValueError):
            continue
    return out

def get_attacker_ip(iface: str = "tun0") -> str:
    """Get attacker IP address from interface.

    ``iface`` is validated before it reaches the command line — see
    ``validate_iface``. An unvalidated value here is remote code execution, because
    the command contains a pipe and ``run_cmd`` therefore runs it through a shell.
    """
    for try_iface in [iface, 'eth0', 'ens33', 'wlan0']:
        try:
            safe_iface = validate_iface(try_iface)
        except ValueError:
            # Not a usable interface name — skip to the next candidate rather than
            # passing anything through to the shell.
            continue
        try:
            result = run_cmd(
                f"ip -4 addr show {safe_iface} | grep -oP '(?<=inet\\s)\\d+(\\.\\d+){{3}}'",
                timeout=5, show=False)
            ip = result.strip().split('\n')[0].strip()
            if re.match(r'^\d+\.\d+\.\d+\.\d+$', ip):
                return ip
        except Exception:
            continue
    return "127.0.0.1"

def update_etc_hosts(ip: str, hostnames: List[str]) -> bool:
    """Add entries to /etc/hosts if needed."""
    log = get_log()
    
    try:
        with open('/etc/hosts', 'r') as f:
            hosts_content = f.read()
        
        entries_needed = [h for h in hostnames if h not in hosts_content]
        
        if entries_needed:
            entry = f"{ip} {' '.join(entries_needed)}"
            log.warn(f"Add to /etc/hosts: {entry}")
            
            try:
                with open('/etc/hosts', 'a') as f:
                    f.write(f"\n{entry}\n")
                log.info(f"Added to /etc/hosts: {entry}")
                return True
            except PermissionError:
                log.warn("Cannot write to /etc/hosts (run as root or add manually)")
                return False
        
        return True
    
    except Exception as e:
        log.error(f"Error checking /etc/hosts: {e}")
        return False

def sanitize_path_component(component: str) -> str:
    """Sanitize a path component to prevent directory traversal."""
    # Remove any path separators and special chars
    safe = re.sub(r'[^\w\.-]', '_', component)
    # Remove leading dots
    safe = safe.lstrip('.')
    # Limit length
    return safe[:100]

def safe_join_path(base: Path, *components: str) -> Path:
    """Safely join path components and validate result."""
    base = base.resolve()
    
    # Sanitize all components
    safe_components = [sanitize_path_component(c) for c in components]
    
    # Join paths
    result = base.joinpath(*safe_components).resolve()
    
    # Ensure result is within base
    if not str(result).startswith(str(base)):
        raise ValueError(f"Path traversal attempt blocked: {components}")
    
    return result

def parse_nxc_shares(output: str) -> List[Dict]:
    """Parse NetExec/CrackMapExec share enumeration output."""
    shares = []
    
    for line in output.strip().split('\n'):
        match = re.match(
            r'SMB\s+\S+\s+\d+\s+\S+\s+(\S+)\s+(READ|WRITE|READ,WRITE|READ, WRITE|)\s*(.*)',
            line
        )
        
        if match:
            share_name = match.group(1).strip()
            permissions = match.group(2).strip()
            remark = match.group(3).strip()

            # Skip header/junk lines
            if share_name in ('-----', 'Share', '-', '[*]', '[+]', '[-]',
                              'Enumerated', '*', 'Permissions', 'Remark'):
                continue
            if len(share_name) <= 1:
                continue
            if share_name.startswith('[') or share_name.startswith('Windows'):
                continue

            # Determine permissions
            perm = SharePermission.NONE
            if 'READ' in permissions:
                perm |= SharePermission.READ
            if 'WRITE' in permissions:
                perm |= SharePermission.WRITE

            shares.append({
                'name': share_name,
                'permissions': permissions,
                'remark': remark,
                'readable': bool(perm & SharePermission.READ),
                'writable': bool(perm & SharePermission.WRITE),
            })
    
    return shares

def build_nxc_auth(cred: Credential, state: AttackState) -> List[str]:
    """
    Build NetExec authentication arguments safely.
    Returns list of arguments (no shell injection possible).
    """
    args = []
    
    if cred.has_hash:
        args.extend(['-u', cred.username, '-H', cred.nthash])
    elif cred.has_password:
        args.extend(['-u', cred.username, '-p', cred.password])
    else:
        return []
    
    # Use DNS domain name, not NetBIOS
    domain = state.get_correct_domain()
    
    if domain:
        args.extend(['-d', domain])
    else:
        args.append('--local-auth')
    
    return args

def build_impacket_auth(cred: Credential, target: str, state: AttackState) -> List[str]:
    """
    Build Impacket authentication string safely.
    Format: domain/user:pass@target or domain/user@target -hashes ...
    """
    domain = state.get_correct_domain() or ""
    
    if cred.has_password:
        # domain/user:pass@target
        auth_str = f"{domain}/{cred.username}:{cred.password}@{target}"
        return [auth_str]
    elif cred.has_hash:
        # domain/user@target -hashes LM:NT
        auth_str = f"{domain}/{cred.username}@{target}"
        lm_hash = "aad3b435b51404eeaad3b435b51404ee"  # Empty LM hash
        return [auth_str, '-hashes', f"{lm_hash}:{cred.nthash}"]
    else:
        return []

def _normalize_username(username: str) -> str:
    """
    Strip domain prefix from a username.
    'spookysec.local\\skidy' → 'skidy'
    'SMB   10.x   445   HOSTNAME  Administrator' → 'Administrator'
    """
    # Strip nxc SMB banner prefix: "SMB  <ip>  <port>  <name>  <username>"
    m = re.match(r'^SMB\s+\S+\s+\d+\s+\S+\s+(.+)$', username.strip())
    if m:
        username = m.group(1).strip()
    # Strip domain prefix
    if '\\' in username:
        username = username.split('\\')[-1]
    if '/' in username:
        username = username.split('/')[-1]
    return username.strip()

def restrict_perms(path: str):
    """Drop a credential-bearing artifact to owner-only (0600).

    Every other os.chmod in this file is on a generated shell script, so the
    files that actually hold hashes and plaintext passwords were shipping
    world-readable (0644 under the default umask) inside attack_output/.

    A no-op on Windows, where os.chmod only toggles the read-only bit and the
    real access control is the ACL — hence the try/except rather than letting a
    chmod failure abort a chain that has already succeeded.
    """
    try:
        os.chmod(path, 0o600)
    except (OSError, NotImplementedError):
        pass
