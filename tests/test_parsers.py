"""Pure-function units: state persistence, the recon→attack handoff, and the
attack-state merge that Phase 2B performs on a --state-file.

These need no network and no engagement data, which is why they are worth
testing at all: 12k lines of tooling previously had zero coverage.
"""

import json
import os
import stat

import pytest


# ── BoundedSet ───────────────────────────────────────────────────────────

def test_bounded_set_evicts_oldest(phase2a):
    """Unbounded growth on a large domain is a memory problem, so the cap has
    to actually evict rather than silently stop adding."""
    BoundedSet = phase2a.BoundedSet
    bs = BoundedSet(maxsize=3, name="test")
    for i in range(5):
        bs.add(f"item{i}")
    assert len(bs) == 3
    # oldest evicted, newest retained
    assert "item0" not in bs
    assert "item4" in bs


def test_bounded_set_dedupes(phase2a):
    bs = phase2a.BoundedSet(maxsize=10)
    bs.add("same")
    bs.add("same")
    assert len(bs) == 1


def test_bounded_set_recently_used_survives(phase2a):
    """It is LRU, not FIFO — touching an item must save it from eviction.

    failed_creds is a BoundedSet, and dropping a live entry there means
    re-attempting a locked-out account.
    """
    bs = phase2a.BoundedSet(maxsize=3, name="test")
    bs.add("a"); bs.add("b"); bs.add("c")
    bs.add("a")            # refresh the oldest
    bs.add("d")            # forces one eviction
    assert "a" in bs
    assert "b" not in bs


# ── save_state / load_phase2a_state round trip ───────────────────────────

def _readable_by_group(path):
    mode = stat.S_IMODE(os.stat(path).st_mode)
    return bool(mode & (stat.S_IRGRP | stat.S_IROTH))


def test_state_file_is_owner_only(phase2a, tmp_path, monkeypatch):
    """attack_state.json holds every plaintext password and NT hash in the run.

    Every os.chmod in these files was on a generated shell script, so the
    credential artifacts shipped 0644 — world-readable — under the default
    umask. This is the complement to the "document only" decision on the
    SQLite layer: same data, not handed to every local user by the OS.
    """
    if os.name == "nt":
        pytest.skip("POSIX mode bits are not meaningful on Windows")

    state = phase2a.AttackState()
    state.attack_dir = str(tmp_path)
    state.domain = "LAB.LOCAL"
    phase2a.save_state(state)

    state_file = tmp_path / "attack_state.json"
    assert state_file.exists()
    assert not _readable_by_group(state_file), "state file is group/world readable"


def test_state_round_trip(phase2a, phase2b, tmp_path):
    """Phase 2A writes it, Phase 2B reads it back via --state-file.

    The 2A→2B handoff is the only thing joining the two engines; if this
    breaks, 2B silently runs with no credentials.
    """
    if os.name == "nt":
        pytest.skip("POSIX mode bits are not meaningful on Windows")

    a_state = phase2a.AttackState()
    a_state.attack_dir = str(tmp_path)
    a_state.domain = "LAB.LOCAL"
    a_state.netbios_domain = "LAB"
    a_state.dc_ip = "10.0.0.5"
    a_state.krbtgt_hash = "8846f7eaee8fb117ad06bdd830b7586c"
    a_state.credentials.append(
        phase2a.Credential(username="administrator", password="Passw0rdLong",
                           source="test", domain="LAB.LOCAL", is_da=True, verified=True)
    )
    phase2a.save_state(a_state)

    b_state = phase2b.AttackState()
    phase2b.load_phase2a_state(b_state, str(tmp_path / "attack_state.json"))

    assert b_state.domain == "LAB.LOCAL"
    assert b_state.dc_ip == "10.0.0.5"
    assert b_state.krbtgt_hash == "8846f7eaee8fb117ad06bdd830b7586c"
    assert any(c.username == "administrator" for c in b_state.credentials)


def test_state_file_overrides_recon(phase2b, tmp_path):
    """The 2A state file must win over recon's earlier guess.

    It was first-write-wins (`if saved.get(x) and not state.x`), so recon
    always won and --state-file was ignored whenever both had a value —
    even though main()'s own comment said "Then overlay Phase 2A saved
    credentials & context". The state file records what 2A actually
    established against the live DC.
    """
    payload = {
        "domain": "FROM-2A.LOCAL",
        "netbios_domain": "FROM2A",
        "dc_ip": "10.0.0.99",
        "dc_hostname": "dc-from2a",
        "credentials": [],
    }
    path = tmp_path / "attack_state.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    state = phase2b.AttackState()
    state.domain = "FROM-RECON.LOCAL"
    state.netbios_domain = "FROMRECON"
    state.dc_ip = "10.0.0.5"
    state.dc_hostname = "dc-from-recon"

    phase2b.load_phase2a_state(state, str(path))

    assert state.domain == "FROM-2A.LOCAL"
    assert state.dc_ip == "10.0.0.99"
    assert state.dc_hostname == "dc-from2a"


def test_malformed_state_file_does_not_abort(phase2b, tmp_path):
    """A hand-edited or truncated resume file must not kill the whole run.

    Only JSONDecodeError/KeyError were caught; a null field or a credentials
    value that is a dict instead of a list raised TypeError and propagated.
    """
    path = tmp_path / "attack_state.json"

    # credentials as a dict rather than a list
    path.write_text(json.dumps({"credentials": {"a": 1}}), encoding="utf-8")
    phase2b.load_phase2a_state(phase2b.AttackState(), str(path))  # must not raise

    # a null field where a string is expected
    path.write_text(json.dumps({"domain": None, "dc_ip": None, "credentials": []}),
                    encoding="utf-8")
    phase2b.load_phase2a_state(phase2b.AttackState(), str(path))  # must not raise

    # genuinely broken JSON
    path.write_text("{not json", encoding="utf-8")
    phase2b.load_phase2a_state(phase2b.AttackState(), str(path))  # must not raise


def test_missing_state_file_is_not_fatal(phase2b, tmp_path):
    phase2b.load_phase2a_state(phase2b.AttackState(), str(tmp_path / "nope.json"))


# ── the recon→attack services contract ───────────────────────────────────

def test_parse_services_coerces_string_keys(phase2b):
    """JSON object keys are always strings.

    recon wrote `"services": {}` — hardcoded, with the comment "Not needed by
    exploitation engine" — while both attack phases read
    `{int(k): v for k, v in h.get('services', {}).items()}`. The handoff was
    dead in both directions: recon never sent the data, the readers never
    got anything.
    """
    assert phase2b._parse_services({"445": "microsoft-ds", "88": "kerberos"}) == {
        445: "microsoft-ds", 88: "kerberos"
    }


@pytest.mark.parametrize("bad", [None, [], "nope", 42, {"not-a-port": "x"}])
def test_parse_services_tolerates_junk(phase2b, bad):
    """Purely informational field — must never abort a host load."""
    assert phase2b._parse_services(bad) == {}


def test_recon_actually_writes_services(recon):
    """Guard the writer side, since the readers alone cannot catch it."""
    source = open(recon.__file__, encoding="utf-8").read()
    assert '"services": {}' not in source, "recon still writes an empty services map"
    assert "port_services.items()" in source


# ── --timeout ────────────────────────────────────────────────────────────

TIMEOUT_CONSTANTS = (
    "CMD_TIMEOUT", "SPRAY_TIMEOUT", "DCSYNC_TIMEOUT", "BLOODHOUND_TIMEOUT",
    "LATERAL_TIMEOUT", "SHARE_DOWNLOAD_TIMEOUT", "DEFAULT_TIMEOUT",
)


@pytest.fixture
def restore_timeouts():
    """apply_timeout_scale mutates module globals; put them back after."""
    import phase2a_initial_exploitation
    import phase2b_post_exploitation
    saved = {m: {n: getattr(m, n) for n in TIMEOUT_CONSTANTS}
             for m in (phase2a_initial_exploitation, phase2b_post_exploitation)}
    yield
    for mod, values in saved.items():
        for name, value in values.items():
            setattr(mod, name, value)


def test_timeout_flag_is_honored(phase2a, phase2b, restore_timeouts):
    """--timeout was declared and never read: every call site passed a module
    constant, so passing a different value did nothing at all.

    It is treated as a request for a different general budget, with the
    specialised constants scaled by the same ratio — flattening them would
    throw away the deliberate per-operation tuning (a 5-minute DCSync and a
    1-minute lateral exec are meant to differ).
    """
    for mod in (phase2a, phase2b):
        mod.apply_timeout_scale(180)
        assert mod.DEFAULT_TIMEOUT == 180
        assert mod.CMD_TIMEOUT > 120
        assert mod.DCSYNC_TIMEOUT > 300
        assert mod.LATERAL_TIMEOUT > 60


def test_default_timeout_is_a_no_op(phase2a, restore_timeouts):
    before = tuple(getattr(phase2a, n) for n in TIMEOUT_CONSTANTS)
    phase2a.apply_timeout_scale(phase2a.DEFAULT_TIMEOUT)
    assert tuple(getattr(phase2a, n) for n in TIMEOUT_CONSTANTS) == before


def test_nonpositive_timeout_is_ignored(phase2a, restore_timeouts):
    before = tuple(getattr(phase2a, n) for n in TIMEOUT_CONSTANTS)
    phase2a.apply_timeout_scale(0)
    phase2a.apply_timeout_scale(-5)
    assert tuple(getattr(phase2a, n) for n in TIMEOUT_CONSTANTS) == before


# ── non-interactive ──────────────────────────────────────────────────────

def test_recon_safe_input_never_blocks(recon):
    """recon is spawned by the dashboard with piped stdin.

    Its two input() calls would block on a read that never gets a writer, so
    the run hung until the HTTP request timed out rather than failing.
    """
    assert recon.safe_input("prompt: ", "fallback") == "fallback"

    recon.NON_INTERACTIVE = True
    try:
        assert recon.safe_input("prompt: ", "fallback") == "fallback"
    finally:
        recon.NON_INTERACTIVE = False


# ── hosts.json is a trust boundary ───────────────────────────────────────

def _write_hosts(tmp_path, records):
    """Minimal recon_dir with a hosts.json, and an AttackState pointing at it."""
    from ad_vapt.state import AttackState
    recon_dir = tmp_path / "recon_output"
    recon_dir.mkdir(exist_ok=True)
    (recon_dir / "hosts.json").write_text(json.dumps(records), encoding="utf-8")
    state = AttackState()
    state.recon_dir = str(recon_dir)
    return state


def test_load_hosts_rejects_injected_ip(phase2a, tmp_path):
    """The second confirmed RCE's source: `ip` from hosts.json.

    That value reached a shell f-string in the phase2a gobuster call. The loader
    is where it has to stop, because everything downstream — URLs, and that one
    command — assumes it is already a literal address.
    """
    state = _write_hosts(tmp_path, [
        {"ip": "10.0.0.1; touch /tmp/pwned", "hostname": "evil", "ports": [80]},
        {"ip": "10.0.0.2`id`", "hostname": "evil2", "ports": [80]},
        {"ip": "10.0.0.3$(id)", "hostname": "evil3", "ports": [80]},
        {"ip": "999.999.999.999", "hostname": "evil4", "ports": [80]},
        {"ip": "localhost", "hostname": "evil5", "ports": [80]},
    ])

    phase2a._load_hosts(state)

    loaded = [h.ip for h in state.hosts]
    assert loaded == [], f"hostile records were loaded: {loaded}"


def test_load_hosts_keeps_valid_records(phase2a, tmp_path):
    """Guard against over-correction: real recon output must still load.

    A filter that rejected everything would satisfy the test above while
    silently breaking every engagement — a failure that looks like "no hosts
    found" rather than an error.
    """
    state = _write_hosts(tmp_path, [
        {"ip": "10.0.0.1", "hostname": "dc01", "ports": [445], "is_dc": True},
        {"ip": "10.0.0.2; touch /tmp/pwned", "hostname": "evil", "ports": [80]},
        {"ip": "10.0.0.3", "hostname": "fs01", "ports": [445]},
    ])

    phase2a._load_hosts(state)

    ips = sorted(h.ip for h in state.hosts)
    assert ips == ["10.0.0.1", "10.0.0.3"], f"valid hosts lost: {ips}"
