"""Reading and writing attack_state.json."""

from __future__ import annotations

from datetime import datetime
import json
import os
from pathlib import Path

from .log import get_log

from .state import AttackState, Credential

from .util import restrict_perms


def save_state(state: AttackState):
    """Save attack state with atomic write."""
    log = get_log()
    
    state_file = Path(state.attack_dir) / "attack_state.json"
    temp_file = state_file.with_suffix('.json.tmp')

    # Restrict the temp file *before* it exists: os.replace carries the source
    # mode onto the destination, and more importantly the credentials are on
    # disk for the whole duration of the json.dump below.
    restrict_perms(temp_file)

    try:
        with open(temp_file, 'w') as f:
            json.dump({
                'timestamp': datetime.now().isoformat(),
                'cascade_round': state.cascade_round,
                'domain': state.domain,
                'netbios_domain': state.netbios_domain,
                'dc_ip': state.dc_ip,
                'dc_hostname': state.dc_hostname,
                'domain_sid': state.domain_sid,
                'krbtgt_hash': state.krbtgt_hash,
                'da_users': state.da_users,
                'maq': state.maq,
                'credentials': [
                    {
                        'username': c.username,
                        'password': c.password,
                        'nthash': c.nthash,
                        'source': c.source,
                        'domain': c.domain,
                        'is_da': c.is_da,
                        'verified': c.verified,
                        'asrep_only': c.asrep_only,
                    }
                    for c in state.credentials if not c.is_machine
                ],
                'shells': state.shells_obtained,
                'relay_targets': state.relay_targets,
            }, f, indent=2)
        
        # Atomic rename
        os.replace(temp_file, state_file)

        # This file holds every captured plaintext password and NT hash in the
        # run, and Phase 2B is handed it via --state-file. Owner-only.
        restrict_perms(state_file)

    except Exception as e:
        log.error(f"Failed to save state: {e}")
        if temp_file.exists():
            temp_file.unlink()

def load_phase2a_state(state: AttackState, state_file: str):
    """Load saved attack_state.json from Phase 2A into current AttackState."""
    log = get_log()
    if not os.path.isfile(state_file):
        log.warn(f"State file not found: {state_file} — starting fresh")
        return

    try:
        with open(state_file) as f:
            saved = json.load(f)

        # Restore credentials. Per-entry rather than per-file: one malformed
        # record should cost you that credential, not the whole resume.
        skipped = 0
        for c in saved.get('credentials') or []:
            if not isinstance(c, dict):
                skipped += 1
                continue
            state.add_credential(Credential(
                username=c.get('username', ''),
                password=c.get('password', ''),
                nthash=c.get('nthash', ''),
                source=c.get('source', 'phase2a'),
                domain=c.get('domain', state.domain),
                is_da=c.get('is_da', False),
                verified=c.get('verified', False),
                asrep_only=c.get('asrep_only', False),
            ))
        if skipped:
            log.warn(f"Skipped {skipped} malformed credential entr(ies) in state file")

        # Restore domain context.
        #
        # These were `if saved.get(x) and not state.x` — first-write-wins, so
        # whatever recon had already populated won and the 2A state file was
        # ignored whenever both had a value. That is backwards: the state file
        # records what 2A actually established against the live DC (it may have
        # corrected the NetBIOS name or pinned the DC IP after enumeration),
        # whereas the recon value is an earlier guess. Explicit --state-file is
        # also a deliberate operator choice, so it should take precedence.
        for field in ('domain', 'netbios_domain', 'dc_ip', 'dc_hostname'):
            value = saved.get(field)
            if value:
                state.__dict__[field] = value

        # Restore attack artifacts
        state.krbtgt_hash  = saved.get('krbtgt_hash', state.krbtgt_hash)
        state.domain_sid   = saved.get('domain_sid', state.domain_sid)
        state.da_users     = saved.get('da_users', state.da_users)
        state.maq          = saved.get('maq', state.maq)
        state.shells_obtained = saved.get('shells', state.shells_obtained)
        state.relay_targets   = saved.get('relay_targets', state.relay_targets)
        state.cascade_round   = saved.get('cascade_round', 0)

        log.info(f"Phase 2A state loaded from {state_file}")
        log.info(f"  Credentials : {len(state.credentials)}")
        log.info(f"  DA users    : {', '.join(state.da_users) if state.da_users else 'none'}")
        log.info(f"  krbtgt hash : {'YES' if state.krbtgt_hash else 'no'}")
        log.info(f"  Domain SID  : {state.domain_sid or 'not set'}")
        log.info(f"  Shells      : {len(state.shells_obtained)}")

    except (json.JSONDecodeError, KeyError, TypeError, ValueError, AttributeError, OSError) as e:
        # A hand-edited or truncated state file surfaces as any of these
        # depending on which field is wrong — e.g. credentials being a dict
        # instead of a list raises TypeError on iteration, a null field raises
        # TypeError on the join below. Catching only JSONDecodeError/KeyError
        # let those propagate and kill the whole Phase 2B run over a resume
        # convenience.
        log.error(f"Failed to parse state file: {e}")
