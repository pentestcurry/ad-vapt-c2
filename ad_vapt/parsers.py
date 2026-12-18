"""Loading recon artifacts and prior run state."""

from __future__ import annotations

from datetime import datetime
import glob
import json
import os
import re
import sys
from typing import List

from . import constants

from .log import Logger, get_log, set_log

from .runner import check_tool, run_cmd

from .state import AttackState, Credential, HostInfo

from .util import _parse_services, get_attacker_ip, update_etc_hosts, validate_ip


def load_recon_data(recon_dir: str, state: AttackState):
    """Load reconnaissance data into attack state."""
    log = get_log()
    log.banner("PHASE 0 — Loading Recon Data")

    state.recon_dir = os.path.abspath(recon_dir)
    if not os.path.isdir(state.recon_dir):
        log.error(f"Recon directory not found: {state.recon_dir}")
        sys.exit(1)

    # Create attack output directory
    dir_name = os.path.basename(state.recon_dir)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    state.attack_dir = os.path.join("attack_output", f"{dir_name}_attack_{timestamp}")
    os.makedirs(state.attack_dir, exist_ok=True)

    # Create subdirectories
    for subdir in ['kerberos', 'dcsync', 'shares', 'ldap', 'bloodhound',
                   'relay', 'privesc', 'lateral', 'loot', 'logs', 'web']:
        os.makedirs(os.path.join(state.attack_dir, subdir), exist_ok=True)

    # Initialize logging
    set_log(Logger(os.path.join(state.attack_dir, 'logs', 'attack.log')))
    log = get_log()

    # Load all recon data
    _load_hosts(state)
    _load_domain_info(state)
    _load_users(state)
    _load_relay_targets(state)
    _load_existing_creds(state)
    _find_impacket(state)
    
    # Get attacker IP
    state.attacker_ip = get_attacker_ip(state.attacker_iface)

    # Discover domain if not loaded
    if not state.domain or not state.dc_ip:
        _discover_domain_from_smb(state)

    # Update /etc/hosts for DC with ALL variations
    if state.dc_ip and state.dc_hostname:
        hostnames = _generate_all_hostname_variations(state)
        update_etc_hosts(state.dc_ip, hostnames)

    # Set domain for all credentials
    if state.domain:
        for cred in state.credentials:
            if not cred.domain:
                cred.domain = state.domain

    _print_recon_summary(state)

def _generate_all_hostname_variations(state: AttackState) -> List[str]:
    """Generate all possible hostname variations for /etc/hosts."""
    hostnames = []
    
    if state.dc_hostname:
        hostnames.append(state.dc_hostname)
        hostnames.append(state.dc_hostname.lower())
        hostnames.append(state.dc_hostname.upper())
        
        if state.domain:
            # Full FQDN variations
            fqdn = f"{state.dc_hostname}.{state.domain}"
            hostnames.append(fqdn)
            hostnames.append(fqdn.lower())
            hostnames.append(fqdn.upper())
        
        if state.netbios_domain and state.netbios_domain != state.domain:
            # NetBIOS FQDN variations
            netbios_fqdn = f"{state.dc_hostname}.{state.netbios_domain}"
            hostnames.append(netbios_fqdn)
            hostnames.append(netbios_fqdn.lower())
    
    # Deduplicate while preserving order
    seen = set()
    unique = []
    for h in hostnames:
        if h.lower() not in seen:
            seen.add(h.lower())
            unique.append(h)
    
    return unique

def _discover_domain_from_smb(state: AttackState):
    """Discover domain info from SMB enumeration."""
    log = get_log()
    
    for host in state.get_smb_hosts():
        result = run_cmd(f"nxc smb {host.ip}", timeout=15, show=False)
        
        # Parse output
        name_match = re.search(r'\(name:(\S+)\)', result)
        domain_match = re.search(r'\(domain:(\S+)\)', result)
        signing_match = re.search(r'\(signing:(True|False)\)', result)

        if domain_match:
            domain = domain_match.group(1)
            
            # Check if it's a real domain (not WORKGROUP)
            if domain and domain.lower() not in constants.WORKGROUP_NAMES:
                if not state.domain:
                    state.domain = domain
                    log.info(f"Domain discovered via SMB: {domain}")
                
                host.domain = domain
                
                if name_match:
                    netbios = name_match.group(1)
                    host.hostname = netbios
                    
                    # Store NetBIOS name if different
                    if netbios.lower() != domain.lower():
                        state.netbios_domain = netbios
                        log.info(f"NetBIOS domain: {netbios}")
                
                if signing_match:
                    host.signing_required = signing_match.group(1) == 'True'
                
                # Detect DC
                if host.signing_required and (host.ldap or host.kerberos or len(state.hosts) == 1):
                    host.is_dc = True
                    if not state.dc_ip:
                        state.dc_ip = host.ip
                        state.dc_hostname = host.hostname
                        log.info(f"DC discovered: {host.ip} ({host.hostname})")

    # Fallback DC detection
    if state.domain and not state.dc_ip:
        for host in state.get_smb_hosts():
            if host.signing_required:
                state.dc_ip = host.ip
                state.dc_hostname = host.hostname
                host.is_dc = True
                log.info(f"DC assumed (signing required): {host.ip}")
                break
        
        if not state.dc_ip and state.get_smb_hosts():
            host = state.get_smb_hosts()[0]
            state.dc_ip = host.ip
            state.dc_hostname = host.hostname
            host.is_dc = True
            log.warn(f"DC fallback (only SMB host): {host.ip}")

def _load_hosts(state: AttackState):
    """Load host information from recon data."""
    log = get_log()
    
    hosts_file = os.path.join(state.recon_dir, "hosts.json")
    if os.path.isfile(hosts_file):
        try:
            with open(hosts_file) as f:
                hosts_data = json.load(f)
            
            for h in hosts_data:
                # Validate `ip` at the trust boundary, before it reaches any
                # consumer. recon writes this file, but recon reads a scanned
                # network, and the value flows into URLs and one shell command
                # (the gobuster call in phase2a). A record that does not carry a
                # usable IPv4 literal is skipped rather than loaded, so a malformed
                # or hostile entry cannot propagate.
                try:
                    host_ip = validate_ip(h.get('ip', ''))
                except ValueError as exc:
                    log.warn(f"Skipping host with unusable ip "
                             f"{h.get('ip', '')!r}: {exc}")
                    continue

                host = HostInfo(
                    ip=host_ip,
                    hostname=h.get('hostname', ''),
                    os_info=h.get('os_info', ''),
                    os_type=h.get('os_type', 'unknown'),
                    domain=h.get('domain', ''),
                    ports=h.get('ports', []),
                    # Recon writes {"445": "microsoft-ds", ...}. Tolerate a
                    # missing or malformed value rather than raising KeyError
                    # on a field that is purely informational — the authoritative
                    # service data is the flat smb/ssh/winrm/... flags below,
                    # which is what the chains actually branch on.
                    services=_parse_services(h.get('services')),
                    smb=h.get('smb', False),
                    ssh=h.get('ssh', False),
                    winrm=h.get('winrm', False),
                    rdp=h.get('rdp', False),
                    ftp=h.get('ftp', False),
                    mssql=h.get('mssql', False),
                    web=h.get('web', False),
                    ldap=h.get('ldap', False),
                    kerberos=h.get('kerberos', False),
                    is_dc=h.get('is_dc', False),
                    signing_required=h.get('signing_required', True),
                    null_auth=h.get('null_auth', False),
                )
                state.hosts.append(host)
            
            log.info(f"Loaded {len(state.hosts)} hosts from hosts.json")
            return
            
        except (json.JSONDecodeError, KeyError) as e:
            log.warn(f"Error parsing hosts.json: {e}")
    
    # Fallback to nmap/nxc files
    _load_hosts_from_nmap(state)
    _load_hosts_from_nxc(state)

def _load_hosts_from_nmap(state: AttackState):
    """Load hosts from nmap XML files."""
    log = get_log()
    
    nmap_files = glob.glob(os.path.join(state.recon_dir, "nmap", "*.xml"))
    if not nmap_files:
        nmap_files = glob.glob(os.path.join(state.recon_dir, "*.xml"))
    
    if not nmap_files:
        return
    
    for nmap_file in nmap_files:
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(nmap_file)
            root = tree.getroot()
            
            for host_elem in root.findall('.//host'):
                # Check if host is up
                status = host_elem.find('status')
                if status is not None and status.get('state') != 'up':
                    continue
                
                # Get IP address
                addr_elem = host_elem.find('address[@addrtype="ipv4"]')
                if addr_elem is None:
                    continue
                
                ip = addr_elem.get('addr')
                
                # Get hostname
                hostname = ''
                hostname_elem = host_elem.find('.//hostname')
                if hostname_elem is not None:
                    hostname = hostname_elem.get('name', '')
                
                # Find or create host
                existing = next((h for h in state.hosts if h.ip == ip), None)
                if existing is None:
                    existing = HostInfo(ip=ip, hostname=hostname)
                    state.hosts.append(existing)
                elif hostname and not existing.hostname:
                    existing.hostname = hostname
                
                # Parse ports
                for port_elem in host_elem.findall('.//port'):
                    port_num = int(port_elem.get('portid', 0))
                    
                    state_elem = port_elem.find('state')
                    if state_elem is not None and state_elem.get('state') != 'open':
                        continue
                    
                    service_elem = port_elem.find('service')
                    service_name = service_elem.get('name', '') if service_elem is not None else ''
                    
                    if port_num not in existing.ports:
                        existing.ports.append(port_num)
                    existing.services[port_num] = service_name
                    
                    # Set service flags
                    if port_num in (445, 139):
                        existing.smb = True
                    elif port_num == 22:
                        existing.ssh = True
                    elif port_num in (5985, 5986):
                        existing.winrm = True
                    elif port_num == 3389:
                        existing.rdp = True
                    elif port_num == 21:
                        existing.ftp = True
                    elif port_num == 1433:
                        existing.mssql = True
                    elif port_num in (80, 443, 8080, 8443, 8000, 8888):
                        existing.web = True
                    elif port_num in (389, 636):
                        existing.ldap = True
                    elif port_num == 88:
                        existing.kerberos = True
                    
                    # Get OS info
                    if service_elem is not None:
                        os_info = service_elem.get('product', '')
                        if os_info:
                            existing.os_info = os_info
                            if any(w in os_info.lower() for w in ['windows', 'microsoft']):
                                existing.os_type = 'windows'
                            elif any(w in os_info.lower() for w in ['linux', 'ubuntu', 'debian', 'samba']):
                                existing.os_type = 'linux'
                
                # Detect DC
                if existing.kerberos and existing.ldap:
                    existing.is_dc = True
                    
        except Exception as e:
            log.warn(f"Error parsing nmap file {nmap_file}: {e}")

def _load_hosts_from_nxc(state: AttackState):
    """Load hosts from NetExec output files."""
    nxc_files = glob.glob(os.path.join(state.recon_dir, "nxc", "*.txt"))
    if not nxc_files:
        nxc_files = glob.glob(os.path.join(state.recon_dir, "smb", "*.txt"))
    
    for nxc_file in nxc_files:
        try:
            with open(nxc_file) as f:
                for line in f:
                    match = re.search(
                        r'SMB\s+(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(\S+)\s+\[\*\]\s+'
                        r'(.*?)(?:\(name:(\S+)\))?(?:\(domain:(\S*)\))?'
                        r'(?:\(signing:(True|False|None)\))?'
                        r'(?:\(SMBv1:(True|False|None)\))?'
                        r'(?:\(Null Auth:(True|False)\))?',
                        line)
                    
                    if match:
                        ip = match.group(1)
                        
                        existing = next((h for h in state.hosts if h.ip == ip), None)
                        if existing is None:
                            existing = HostInfo(ip=ip, smb=True)
                            state.hosts.append(existing)
                        
                        existing.smb = True
                        
                        if match.group(3):
                            existing.os_info = match.group(3).strip()
                            if 'windows' in existing.os_info.lower():
                                existing.os_type = 'windows'
                            elif any(w in existing.os_info.lower() for w in ['linux', 'ubuntu', 'samba']):
                                existing.os_type = 'linux'
                        
                        if match.group(4):
                            existing.hostname = match.group(4)
                        if match.group(5):
                            existing.domain = match.group(5)
                        if match.group(6):
                            existing.signing_required = match.group(6) == 'True'
                        if match.group(8):
                            existing.null_auth = match.group(8) == 'True'
                            
        except (IOError, OSError):
            pass

def _load_domain_info(state: AttackState):
    """Load domain information."""
    domain_file = os.path.join(state.recon_dir, "domain.txt")
    if os.path.isfile(domain_file):
        try:
            with open(domain_file) as f:
                state.domain = f.read().strip()
        except IOError:
            pass
    
    domain_json = os.path.join(state.recon_dir, "domain_info.json")
    if os.path.isfile(domain_json):
        try:
            with open(domain_json) as f:
                info = json.load(f)
            state.domain = info.get('domain', state.domain)
            state.dc_ip = info.get('dc_ip', '')
            state.dc_hostname = info.get('dc_hostname', '')
        except (json.JSONDecodeError, IOError):
            pass
    
    # Find DC from hosts
    if not state.dc_ip:
        for host in state.hosts:
            if host.is_dc:
                state.dc_ip = host.ip
                state.dc_hostname = host.hostname
                if host.domain:
                    state.domain = host.domain
                break
    
    # Get domain from any host
    if not state.domain:
        for host in state.hosts:
            if host.domain and host.domain.lower() not in constants.WORKGROUP_NAMES:
                state.domain = host.domain
                break

def _load_users(state: AttackState):
    """Load domain users list."""
    for users_path in [
        os.path.join(state.recon_dir, "users.txt"),
        os.path.join(state.recon_dir, "kerberos", "valid_users.txt"),
    ]:
        if os.path.isfile(users_path):
            try:
                with open(users_path) as f:
                    for line in f:
                        user = line.strip()
                        if user and user not in state.domain_users:
                            state.domain_users.append(user)
            except IOError:
                pass

def _load_relay_targets(state: AttackState):
    """Load NTLM relay targets."""
    relay_file = os.path.join(state.recon_dir, "relay_targets.txt")
    if os.path.isfile(relay_file):
        try:
            with open(relay_file) as f:
                for line in f:
                    ip = line.strip()
                    if ip and re.match(r'^\d+\.\d+\.\d+\.\d+$', ip):
                        state.relay_targets.append(ip)
        except IOError:
            pass
    
    # Add hosts without signing
    for host in state.hosts:
        if host.smb and not host.signing_required and host.ip not in state.relay_targets:
            state.relay_targets.append(host.ip)

def _load_existing_creds(state: AttackState):
    """Load existing credentials from recon phase."""
    log = get_log()
    
    # Check for AS-REP hashes
    asrep_file = os.path.join(state.recon_dir, "kerberos", "asrep_hashes.txt")
    if os.path.isfile(asrep_file):
        log.info(f"AS-REP hashes: {asrep_file}")
    
    # Check hashcat potfile
    potfile = os.path.expanduser("~/.local/share/hashcat/hashcat.potfile")
    if not os.path.isfile(potfile):
        potfile = os.path.expanduser("~/.hashcat/hashcat.potfile")
    
    if os.path.isfile(potfile) and os.path.isfile(asrep_file):
        _check_potfile(asrep_file, potfile, state)
    
    # Load credentials JSON
    creds_file = os.path.join(state.recon_dir, "credentials.json")
    if os.path.isfile(creds_file):
        try:
            with open(creds_file) as f:
                for c in json.load(f):
                    state.add_credential(Credential(
                        username=c.get('username', ''),
                        password=c.get('password', ''),
                        nthash=c.get('nthash', ''),
                        source=c.get('source', 'recon'),
                        domain=c.get('domain', state.domain),
                    ))
        except (json.JSONDecodeError, IOError):
            pass
    
    # Load credentials text file
    creds_txt = os.path.join(state.recon_dir, "credentials.txt")
    if os.path.isfile(creds_txt):
        try:
            with open(creds_txt) as f:
                for line in f:
                    line = line.strip()
                    if ':' in line:
                        parts = line.split(':', 1)
                        state.add_credential(Credential(
                            username=parts[0],
                            password=parts[1],
                            source='recon',
                            domain=state.domain,
                        ))
        except IOError:
            pass

def _check_potfile(hash_file: str, potfile: str, state: AttackState):
    """Check hashcat potfile for cracked hashes."""
    log = get_log()
    
    try:
        with open(potfile) as f:
            potlines = f.readlines()
        
        for potline in potlines:
            potline = potline.strip()
            
            # AS-REP hashes
            if '$krb5asrep$' in potline:
                parts = potline.rsplit(':', 1)
                if len(parts) == 2:
                    user_match = re.search(r'\$krb5asrep\$\d+\$([^@:]+)', parts[0])
                    if user_match:
                        username = user_match.group(1)
                        password = parts[1]
                        
                        cred = Credential(
                            username=username,
                            password=password,
                            source='AS-REP potfile',
                            domain=state.domain,
                            verified=True,
                            asrep_only=False  # FIXED: These ARE usable passwords!
                        )
                        
                        if state.add_credential(cred):
                            log.critical(f"New cred: {username}:{password} (AS-REP potfile)")
    
    except (IOError, OSError):
        pass

def _find_impacket(state: AttackState):
    """Find Impacket installation."""
    log = get_log()
    
    # Check recon venv
    venv_path = os.path.join(state.recon_dir, "impacket_venv")
    if os.path.isdir(venv_path):
        state.impacket_venv = venv_path
        log.info(f"Impacket OK: {venv_path}")
        return
    
    # Check common locations
    for path in [
        os.path.expanduser("~/Pentest/impacket-env"),
        "/opt/impacket/venv",
        os.path.expanduser("~/impacket-env")
    ]:
        if os.path.isdir(path) and os.path.isfile(os.path.join(path, "bin", "python3")):
            state.impacket_venv = path
            log.info(f"Impacket OK: {path}")
            return
    
    # Check PATH
    if check_tool("secretsdump.py"):
        state.impacket_venv = ""
        log.info("Impacket tools available in PATH")
        return
    
    log.warn("Impacket not found! Some attacks will be unavailable.")

def _print_recon_summary(state: AttackState):
    """Print summary of loaded recon data."""
    log = get_log()
    
    log.section("Host Population from Recon Data")
    log.info(f"Total hosts       : {len(state.hosts)}")
    
    smb_hosts = state.get_smb_hosts()
    smb_ips = ', '.join(h.ip for h in smb_hosts[:8])
    if len(smb_hosts) > 8:
        smb_ips += f" (+{len(smb_hosts) - 8} more)"
    log.info(f"SMB hosts         : {len(smb_hosts)} → {smb_ips}")
    
    log.info(f"SSH hosts         : {len(state.get_ssh_hosts())}")
    log.info(f"WinRM hosts       : {len(state.get_winrm_hosts())}")
    log.info(f"FTP hosts         : {len(state.get_ftp_hosts())}")
    log.info(f"RDP hosts         : {len(state.get_rdp_hosts())}")
    log.info(f"MSSQL hosts       : {len(state.get_mssql_hosts())}")
    log.info(f"Web hosts         : {len(state.get_web_hosts())}")
    
    if state.credentials:
        for cred in state.credentials:
            asrep_marker = " [AS-REP ONLY]" if cred.asrep_only else ""
            log.critical(f"New cred: {cred.username} ({cred.source}){asrep_marker}")
            log.info(f"Active context → {cred.username}")
    
    if state.domain:
        log.info(f"Domain            : {state.domain}")
        if state.netbios_domain and state.netbios_domain != state.domain:
            log.info(f"NetBIOS           : {state.netbios_domain}")
    
    if state.dc_ip:
        log.info(f"DC                : {state.dc_ip}")
    
    if state.attacker_ip:
        log.info(f"Attacker          : {state.attacker_ip} ({state.attacker_iface})")
    
    if state.domain_users:
        log.info(f"Users             : {len(state.domain_users)}")
    
    if state.relay_targets:
        log.info(f"Relay tgts        : {len(state.relay_targets)}")
    
    if state.credentials:
        usable_creds = [c for c in state.credentials if c.is_usable_for_auth]
        cred_summary = ", ".join(
            f"{c.username} ({'pwd' if c.has_password else 'hash'})"
            for c in usable_creds[:5]
        )
        log.info(f"Usable creds      : {cred_summary}")
    
    if state.lockout_threshold == 0:
        log.warn(f"Lockout unknown — spray={state.safe_spray_count}")
