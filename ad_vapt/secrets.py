"""Credential extraction from downloaded share content."""

from __future__ import annotations

import base64
import mimetypes
import os
import re
from typing import List

from . import constants

from .log import get_log

from .state import AttackState, Credential


def is_binary_file(filepath: str) -> bool:
    """Detect if file is binary."""
    ext = os.path.splitext(filepath)[1].lower()
    if ext in constants.BINARY_EXTENSIONS:
        return True
    
    mime, _ = mimetypes.guess_type(filepath)
    if mime:
        for prefix in constants.BINARY_MIME_PREFIXES:
            if mime.startswith(prefix):
                return True
    
    try:
        with open(filepath, 'rb') as f:
            chunk = f.read(1024)
            if b'\x00' in chunk:
                return True
    except (IOError, OSError):
        pass
    
    return False

def is_sensitive_filename(filename: str) -> bool:
    """Check if filename matches sensitive patterns."""
    name_lower = filename.lower()
    for pattern in constants.SENSITIVE_FILE_PATTERNS:
        if re.search(pattern, name_lower):
            return True
    return False

def is_plausible_credential(decoded: str) -> bool:
    """Enhanced credential detection with validation."""
    # Must be printable ASCII
    if not all(32 <= ord(c) < 127 for c in decoded):
        return False
    
    # Must contain separator
    if not any(sep in decoded for sep in [':', '@', '\\']):
        return False
    
    # Split on common separators
    parts = re.split(r'[:@\\]', decoded)
    if len(parts) < 2:
        return False
    
    username = parts[0]
    password = parts[-1] if len(parts) > 1 else ""
    
    # Username validation
    if not (2 <= len(username) <= 64):
        return False
    if not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9._-]*$', username):
        return False
    
    # Password validation
    if len(password) < 8:  # Minimum reasonable length
        return False
    if password == username:  # Trivial password
        return False
    
    # Check for common test strings
    test_strings = {'test', 'password', '123456', 'admin', 'user'}
    if password.lower() in test_strings:
        return False
    
    return True

def extract_creds_from_text(text: str, source: str, state: AttackState) -> List[Credential]:
    """Extract credentials from text with validation."""
    log = get_log()
    found = []
    
    patterns = [
        r'(\w[\w.-]*)@([\w.-]+):(\S+)',  # user@domain:pass
        r'(\w[\w.-]*)\\(\w[\w.-]*):(\S+)',  # domain\user:pass
        r'([\w.-]+):([\w.-]+)@(\S+)',  # user:pass@target
    ]
    
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            groups = match.groups()
            if len(groups) >= 2:
                if '@' in match.group(0) and ':' in match.group(0):
                    # user@domain:pass
                    user = groups[0]
                    domain = groups[1] if len(groups) > 1 else ""
                    password = groups[2] if len(groups) > 2 else groups[1]
                elif '\\' in match.group(0):
                    # domain\user:pass
                    domain = groups[0]
                    user = groups[1]
                    password = groups[2]
                else:
                    continue
                
                # Validate before adding
                if len(user) >= 2 and len(password) >= 6:
                    cred = Credential(
                        username=user, 
                        password=password, 
                        domain=domain, 
                        source=source
                    )
                    if state.add_credential(cred):
                        log.critical(f"New cred found: {cred.username} ({source})")
                        found.append(cred)
    
    return found

def extract_base64_from_file(filepath: str, state: AttackState) -> List[Credential]:
    """Extract and decode base64 credentials from file."""
    log = get_log()
    
    if is_binary_file(filepath):
        return []
    
    # Size check
    if os.path.getsize(filepath) > constants.MAX_FILE_SIZE:
        log.warn(f"File too large, skipping: {filepath}")
        return []
    
    found = []
    try:
        with open(filepath, 'r', errors='replace') as f:
            content = f.read(constants.MAX_FILE_SIZE)
        
        # Match base64 strings (at least 16 chars)
        b64_pattern = re.compile(r'[A-Za-z0-9+/]{16,}={0,2}')
        
        for match in b64_pattern.finditer(content):
            b64str = match.group(0)
            
            # Skip if too short or too long
            if len(b64str) < 20 or len(b64str) > 200:
                continue
            
            try:
                decoded = base64.b64decode(b64str).decode('utf-8', errors='strict')
                
                if is_plausible_credential(decoded):
                    log.high(f"Base64 decoded from {os.path.basename(filepath)}: {decoded[:50]}...")
                    creds = extract_creds_from_text(decoded, f"base64:{filepath}", state)
                    found.extend(creds)
                    
            except (base64.binascii.Error, UnicodeDecodeError):
                continue
    
    except (IOError, OSError) as e:
        log.error(f"Cannot read file {filepath}: {e}")
    
    return found

def scan_file_for_secrets(filepath: str, state: AttackState) -> List[Credential]:
    """Scan file for credentials and secrets."""
    log = get_log()
    found = []
    
    if is_binary_file(filepath):
        return found
    
    # Size check
    if os.path.getsize(filepath) > constants.MAX_FILE_SIZE:
        log.warn(f"File too large, skipping: {filepath}")
        return found
    
    try:
        with open(filepath, 'r', errors='replace') as f:
            content = f.read(constants.MAX_FILE_SIZE)
    except (IOError, OSError) as e:
        log.error(f"Cannot read {filepath}: {e}")
        return found

    source = os.path.basename(filepath)
    
    # Extract credentials
    found.extend(extract_creds_from_text(content, source, state))
    found.extend(extract_base64_from_file(filepath, state))

    # Check for GPP cpassword
    if re.search(r'cpassword\s*=\s*"([^"]+)"', content, re.IGNORECASE):
        log.critical(f"GPP cpassword found in {source}!")
    
    # Check for private keys
    if 'BEGIN RSA PRIVATE KEY' in content or 'BEGIN OPENSSH PRIVATE KEY' in content:
        log.high(f"Private key found: {source}")

    return found
