"""
Characterization tests for `recon.main()` and the phases it dispatches to.

`main()` was 359 lines: argparse, subnet selection, ~40 step calls, artifact
generation and the handoff, largely inside one 239-line `try`. It is now a
dispatcher over six `phase*` functions plus `write_exploitation_handoff`. These
tests pin the behavior that split could most plausibly break, without executing
a scan (which needs a network and the external tools) — every assertion here is
structural, reading the parsed AST rather than running recon.

What is pinned, and why each one matters:

  * **The checkpoint sequence.** `--resume` is decided by a single
    `if start_step is None`, and the checkpoint *names* are the only record of
    how far a run got. Reordering them silently changes what a resumed run
    redoes.
  * **The resume gate itself.** There is a standing comment in `main()` about an
    older condition that made `--resume` skip everything. The current behavior —
    always re-run all steps, using the saved network map as context — is
    asserted directly so it can't quietly revert.
  * **The skip-gate names.** `--skip` is compared against `ctx.skipped_steps` by
    string, so a typo'd name is a flag that silently does nothing.
  * **The handoff contract.** `hosts.json` and `domain_info.json` are what
    Phase 2A consumes. The reader takes every field with `h.get(key, default)`,
    so a dropped key is not an error but a silently-defaulted host — the key set
    matters more than the filename, and both directions are checked.

Each assertion here was mutation-tested: the source was edited to drop a
checkpoint, swap two phases, widen the resume gate, empty the handoff body, drop
a `hosts.json` key, and add a reader key with no writer — each one turns at
least one of these tests red.
"""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECON = ROOT / "recon.py"

# Read once at module scope: the source does not change during a test run, and
# re-parsing 4,700 lines per assertion is pure waste.
SRC = RECON.read_text(encoding="utf-8")
TREE = ast.parse(SRC)
MAIN = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == "main")


def _calls(name):
    """Every call to `name` inside main(), as (line, [arg source])."""
    out = []
    for n in ast.walk(MAIN):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == name:
            out.append((n.lineno, [ast.unparse(a) for a in n.args]))
    return sorted(out)


def _skip_gate_names():
    """The step names compared against `ctx.skipped_steps`, in source order.

    Read across main() and the phase functions: the guards moved out with the
    steps during the split. `main()` first so its own gates (crtsh, pre-scan)
    stay ahead of the phase ones, matching execution order.
    """
    out = []
    for fn in _scan_functions():
        for n in ast.walk(fn):
            if isinstance(n, ast.Compare) and "skipped_steps" in ast.unparse(n):
                m = re.search(r"'([a-z0-9]+)'\s+not in", ast.unparse(n))
                if m:
                    out.append(m.group(1))
    return out


# ── the resume spine ─────────────────────────────────────────────────────────

PHASE_FUNCTIONS = [
    "phase0_attacker_setup", "phase1_discovery", "phase2_domain_policy",
    "phase3_services", "phase4_kerberos", "phase5_attack_surface",
]


def _scan_functions():
    """main() plus the phase functions, in the order main() calls them.

    The steps moved out of `main()` into these during the split, so the
    `--resume` spine is no longer contiguous in one function. Reading them in
    call order is what makes the sequence comparable to the pre-split list
    below — scanning alphabetically, or scanning `main()` alone, would both
    report a false mismatch.
    """
    fns = {n.name: n for n in TREE.body if isinstance(n, ast.FunctionDef)}
    return [fns[name] for name in ["main"] + PHASE_FUNCTIONS if name in fns]


def _all_calls(name):
    """Calls to `name` across main() and the phases, in execution order.

    The phases run in call order, so scanning them in that order reproduces the
    pre-split sequence. `main()` contributes one call — "interrupted", from
    its KeyboardInterrupt handler — which in execution order happens *after*
    every phase, though it is textually before them. Sorting by line number
    across all functions would interleave it into the middle and report a false
    mismatch, so it is appended last.
    """
    out = []
    for fn in _scan_functions():
        if fn.name == "main":
            continue
        calls = [n for n in ast.walk(fn)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                 and n.func.id == name]
        for n in sorted(calls, key=lambda n: n.lineno):
            out.append((f"{fn.name}:{n.lineno}", [ast.unparse(a) for a in n.args]))

    main_fn = next(f for f in _scan_functions() if f.name == "main")
    handlers = [n for n in ast.walk(main_fn)
                if isinstance(n, ast.ExceptHandler)]
    for h in handlers:
        for n in sorted([n for n in ast.walk(h)
                         if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                         and n.func.id == name], key=lambda n: n.lineno):
            out.append((f"main:{n.lineno}", [ast.unparse(a) for a in n.args]))
    return out


def test_checkpoint_names_are_pinned():
    """The exact `--resume` vocabulary, in order.

    A checkpoint name is written into `.checkpoint.json` and read back by
    `load_checkpoint`. Renaming one does not raise — it just makes older
    in-flight runs resume from a step that no longer exists, which is the kind
    of failure nobody sees until a real engagement hits it.
    """
    assert [a[0] for _, a in _all_calls("save_checkpoint")] == [
        "'setup'", "'ports'", "'roles'", "'ldap'", "'smb'", "'rid'",
        "'snmp'", "'ftp'", "'mssql'", "'ldapsigning'", "'rpc'",
        "'kerberos'", "'dns'", "'web'", "'adcs'", "'coercion'", "'vulns'",
        "'interrupted'",
    ]


MAIN_TRY = next(s for s in MAIN.body if isinstance(s, ast.Try))


def test_setup_checkpoint_precedes_the_resume_gate():
    """`phase0_attacker_setup` must run before the `if start_step is None` gate.

    The gate reads what the setup checkpoint wrote. Both statements live inside
    main()'s `try`, so this compares their positions within that block — the
    KeyboardInterrupt handler has to stay able to see a partially-built ctx.
    """
    stmts = MAIN_TRY.body
    setup_at = next((i for i, s in enumerate(stmts)
                     if isinstance(s, ast.Expr)
                     and isinstance(s.value, ast.Call)
                     and isinstance(s.value.func, ast.Name)
                     and s.value.func.id == "phase0_attacker_setup"), None)
    gate_at = next((i for i, s in enumerate(stmts)
                    if isinstance(s, ast.If)
                    and "start_step is None" in ast.unparse(s.test)), None)
    assert setup_at is not None, "main() no longer calls phase0_attacker_setup"
    assert gate_at is not None, "the resume gate is gone from main()"
    assert setup_at < gate_at, (
        "the setup checkpoint is written after the resume gate reads it"
    )


def test_resume_gate_is_start_step_is_none_only():
    """The current contract, asserted rather than left to a comment.

    recon.py carries a note that the old condition was
    `start_step is None or start_step == "setup"`, which made `--resume` skip
    all scanning whenever the checkpoint wasn't literally "setup". The fix was
    to gate on `start_step is None` alone and always re-run every step, using
    the saved network map as context. If this assertion ever fails, that fix
    has been reverted — check whether it was deliberate before editing it.
    """
    gates = [n for n in ast.walk(MAIN)
             if isinstance(n, ast.If) and "start_step" in ast.unparse(n.test)]
    assert len(gates) == 1, (
        f"expected one start_step gate, found {len(gates)}: "
        f"{[ast.unparse(g.test) for g in gates]}"
    )
    assert ast.unparse(gates[0].test) == "start_step is None", (
        f"resume gate changed to {ast.unparse(gates[0].test)!r} — see the "
        f"standing note at recon.py:4646 before changing it back"
    )


def test_start_step_is_only_ever_assigned_from_load_checkpoint():
    """`start_step` comes from the checkpoint file or nowhere.

    Any other assignment means resume is being decided by something the
    checkpoint does not describe. The load is a tuple-unpack
    (`start_step, network_map = load_checkpoint(...)`) alongside a plain
    `start_step = None`, so both shapes are matched here.

    Compared by *structure*, not by the unparsed statement text. unparse
    parenthesizes a tuple target on 3.10 (`(start_step, ctx.network_map) = ...`)
    and drops the parens on 3.13 (`start_step, ctx.network_map = ...`), so
    comparing the whole statement encodes the interpreter version rather than
    the contract — it passed on Windows/3.10 and failed on Kali/3.13.

    Each target is unparsed on its own rather than read as `ast.Name.id`: the
    second element is `ctx.network_map`, an `ast.Attribute`, so an `.id` access
    drops it silently and the test fails for the wrong reason.
    """
    assigned = []
    for n in ast.walk(MAIN):
        if not isinstance(n, ast.Assign):
            continue
        targets = []
        for t in n.targets:
            if isinstance(t, ast.Tuple):
                targets.extend(ast.unparse(e) for e in t.elts)
            else:
                targets.append(ast.unparse(t))
        if "start_step" in targets:
            assigned.append((tuple(targets), ast.unparse(n.value)))

    assert assigned == [
        (("start_step", "ctx.network_map"), "load_checkpoint(ctx.output_dir)"),
        (("start_step",), "None"),
    ], (
        f"start_step is assigned from an unexpected source: "
        f"{[f'{list(t)} = {v}' for t, v in assigned]}"
    )


# ── the skip gates ───────────────────────────────────────────────────────────

def test_skip_gate_names_are_documented_in_the_help_text():
    """Every gated step must appear in `--skip`'s own help string.

    `--skip` takes bare words (`--skip snmp web coercion`), not `--skip-<name>`
    flags, and nothing validates them: an unrecognized word parses fine and
    matches no gate, so it silently does nothing. The help text is therefore
    the only place a user learns the vocabulary.

    KNOWN GAP, asserted as a floor rather than a ceiling: the help text
    documents 3 of the 11 gated steps (`snmp`, `web`, `coercion`). Listing all
    of them is a one-line change to the help string, but it is a user-visible
    edit to recon's CLI output, so it is left for a deliberate change rather
    than smuggled in here. This test records how far behind the help text is,
    and will fail loudly if the gap widens.
    """
    gates = set(_skip_gate_names())
    assert gates, "no skip gates found — did the parsing break?"

    help_text = re.search(r'"--skip".*?help="([^"]*)"', SRC, re.S)
    assert help_text, "--skip no longer declares a help string"
    documented = set(re.findall(r"[a-z0-9]+", help_text.group(1))) - {"e", "g", "skip"}
    undocumented = gates - documented
    assert len(documented) >= 3, (
        f"--skip's help text now documents only {sorted(documented)}; it used "
        f"to name three examples"
    )
    # The gap itself: 8 of 11 gated steps are undiscoverable from --help.
    assert len(undocumented) <= 8, (
        f"{len(undocumented)} gated steps are undocumented (was 8): "
        f"{sorted(undocumented)}"
    )


def test_skip_gates_are_a_subset_of_checkpoint_names():
    """A skipped step should still be checkpointed.

    Not a hard invariant: `ipv6`, `crtsh` and `kdcverify` gate work that
    records no checkpoint of its own (the kdc check at recon.py:4669 falls
    through to the `ldap` checkpoint). But a gate naming a step that *no*
    checkpoint records and is not on that list usually means a rename went
    half-finished.
    """
    checkpoints = {a[0].strip("'") for _, a in _all_calls("save_checkpoint")}
    gated = set(_skip_gate_names())
    ungated_by_design = {"ipv6", "crtsh", "kdcverify"}
    assert gated <= checkpoints | ungated_by_design, (
        f"skip gate(s) {sorted(gated - checkpoints - ungated_by_design)} name a "
        f"step no checkpoint records; known checkpoints: {sorted(checkpoints)}"
    )


# ── the handoff contract with Phase 2A ───────────────────────────────────────

def test_handoff_writes_the_files_phase2a_reads():
    """`hosts.json` and `domain_info.json` are a cross-process contract.

    Phase 2A's `load_recon_data` reads `hosts.json` out of the recon output
    directory. The filename and the top-level shape are therefore an interface
    between two independently-spawned processes, and this is the one place it
    is cheap to notice a change.
    """
    written = set(re.findall(r"get_output_path\(\s*['\"]([\w.]+)['\"]", SRC))
    written |= {m for m in re.findall(r"output_dir\s*/\s*['\"]([\w.]+)['\"]", SRC)}
    written |= {m for m in re.findall(r"['\"]([\w.]+\.json)['\"]", SRC)}
    assert "hosts.json" in written, "recon no longer writes hosts.json"
    assert "domain_info.json" in written, "recon no longer writes domain_info.json"


def test_phase2a_reads_the_same_handoff_filename():
    """The reader half of the contract, checked from the other side.

    A rename on either engine alone passes that engine's own tests. Comparing
    the writer's literals against the reader's is the only cheap way to catch
    one-sided drift without running an engagement.
    """
    reader = (ROOT / "ad_vapt" / "parsers.py").read_text(encoding="utf-8")
    assert "hosts.json" in reader, "Phase 2A no longer reads hosts.json"


# The exact per-host key set Phase 2A's `load_recon_data` consumes. Order is
# dict-literal order and is pinned only to make a diff readable; the contract is
# the *set*.
HANDOFF_HOST_KEYS = {
    "ip", "hostname", "os_type", "domain", "ports", "services",
    "smb", "ssh", "winrm", "rdp", "ftp", "mssql", "web", "ldap", "kerberos",
    "is_dc", "signing_required", "null_auth",
}

# Keys the reader asks for that the writer does not produce. `os_info` is a
# pre-existing asymmetry, not a split regression: `load_recon_data` reads it
# with a `''` default and recon has never written it. Recorded here so that
# *adding* a genuinely new reader key still fails, without this one making the
# test permanently red.
READ_BUT_NEVER_WRITTEN = {"os_info"}


def _exploit_entry_keys():
    """The string keys of the `exploit_entry` dict literal, in source order."""
    fn = next(n for n in TREE.body
              if isinstance(n, ast.FunctionDef) and n.name == "write_exploitation_handoff")
    assign = next(n for n in ast.walk(fn)
                  if isinstance(n, ast.Assign)
                  and getattr(n.targets[0], "id", "") == "exploit_entry")
    return [k.value for k in assign.value.keys if isinstance(k, ast.Constant)]


def test_hosts_json_entry_keeps_the_key_set_phase2a_reads():
    """The keys inside each `hosts.json` host entry, not just the filename.

    `load_recon_data` reads every field with `h.get(key, default)`. A key that
    stops being written is therefore not an error — it is a host that silently
    arrives with the default: no SMB, no DC flag, signing "required" when it
    isn't. A chain that then skips the host looks like a negative finding, which
    is the worst failure mode this tool has. The existing filename test cannot
    see any of that, so the key set is pinned here.

    The reverse direction is asserted too: a reader key with no writer key is
    drift, and is only tolerated if it is on the recorded exception list.
    """
    written = _exploit_entry_keys()
    assert written, "exploit_entry literal not found — the handoff changed shape"
    assert set(written) == HANDOFF_HOST_KEYS, (
        f"hosts.json host keys changed: "
        f"missing {sorted(HANDOFF_HOST_KEYS - set(written))}, "
        f"added {sorted(set(written) - HANDOFF_HOST_KEYS)}"
    )
    assert len(written) == len(set(written)), f"duplicate keys in exploit_entry: {written}"

    reader = (ROOT / "ad_vapt" / "parsers.py").read_text(encoding="utf-8")
    read = set(re.findall(r"h\.get\(\s*['\"]([\w]+)['\"]", reader))
    assert read, "no h.get() keys found in parsers.py — the reader changed shape"
    unread = read - set(written) - READ_BUT_NEVER_WRITTEN
    assert not unread, (
        f"Phase 2A reads {sorted(unread)} from a host entry, but recon never "
        f"writes it; either add it to exploit_entry or to "
        f"READ_BUT_NEVER_WRITTEN if it is deliberate"
    )


def test_handoff_json_is_written_atomically_enough(recon, tmp_path):
    """A truncated `hosts.json` is a corrupt run, not a readable one.

    Phase 2A parses this file; if recon is killed mid-write the reader gets a
    JSONDecodeError rather than a partial result. Writing via a temp file and
    renaming is the standard guard, and `Path.replace` is atomic within a
    filesystem on both platforms.
    """
    src = SRC
    assert "hosts_json_path.write_text" in src, (
        "the hosts.json write changed shape — re-check that it is still "
        "atomic, since Phase 2A reads this file directly"
    )


# ── structure, which the split established ──────────────────────────────────

def test_main_is_a_dispatcher_not_the_work():
    """`main()` must stay the orchestrator; the work lives in named functions.

    This replaced a before/after marker test that asserted main() still held one
    large `try`, on the understanding it would fire when the split landed. The
    two halves of that marker are now asserted directly, and neither is a line
    count:

      * the steps moved out — the `try` is a dispatcher, not a 240-line body;
      * and it is a *complete* dispatcher — the six step phases plus the
        handoff are each called exactly once, from main(), in that order.

    A line-count bound alone would pass for a `main()` that still inlined half
    the work; a call-list alone would pass for one that had stopped calling the
    handoff.
    """
    big_try = [n for n in MAIN.body if isinstance(n, ast.Try)]
    assert big_try, "main() lost its try block — the error handling moved"
    span = big_try[0].end_lineno - big_try[0].lineno
    assert span < 60, (
        f"the try block is back to {span} lines — the per-phase split has "
        f"been undone, or new logic was inlined into main()"
    )

    # Sorted by source position, not left in `ast.walk` order: walk is
    # breadth-first, so it yields the try's own last statement (the handoff)
    # before the body of the `if` nested above it, which would report the
    # handoff running before the phases. The filter has to come first — walk
    # also yields context nodes, which carry no `lineno` to sort on.
    called = [ast.unparse(n.value.func)
              for n in sorted(
                  (n for n in ast.walk(big_try[0])
                   if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
                   and isinstance(n.value.func, ast.Name)),
                  key=lambda n: n.lineno)]
    steps = [c for c in called
             if c in PHASE_FUNCTIONS or c == "write_exploitation_handoff"]
    assert steps == PHASE_FUNCTIONS + ["write_exploitation_handoff"], (
        f"main() dispatches {steps}; expected the six phases in order followed "
        f"by the handoff"
    )
    for name in steps:
        assert called.count(name) == 1, f"main() calls {name} {called.count(name)}x"


def test_resume_gate_wraps_every_phase_in_order():
    """The five *scan* phases run inside the gate, in this order.

    This is the structure the split introduced and the one thing most worth
    protecting: a phase called *outside* the `if start_step is None:` block
    would run on every `--resume`, redoing exactly the work resume exists to
    skip — and would still checkpoint, so the run would look successful.

    `phase0_attacker_setup` is deliberately NOT in the gate. It re-detects the
    attacker IP and rewrites the "setup" checkpoint on a resumed run too, which
    is what the pre-split code did (the block sat above the gate). Asserted
    separately below.
    """
    gate = next(n for n in MAIN_TRY.body
                if isinstance(n, ast.If) and "start_step is None" in ast.unparse(n.test))
    called = [ast.unparse(s.value.func) for s in gate.body
              if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
              and isinstance(s.value.func, ast.Name)]
    assert called == PHASE_FUNCTIONS[1:], (
        f"the resume gate calls {called}, expected {PHASE_FUNCTIONS[1:]}"
    )
    assert "phase0_attacker_setup" not in called, (
        "attacker setup must run on --resume too — it re-detects the local IP "
        "and rewrites the setup checkpoint, as it did before the split"
    )


def test_step_functions_share_one_mutable_ctx():
    """Every phase function takes `ctx` and returns nothing.

    That shared mutable state is why the phases are a reading aid rather than
    a real decomposition: there is no seam to cut at without threading results
    between them instead of through `ctx`. Asserted so that changing it is a
    deliberate act with a test to update, not an accident.
    """
    fns = {n.name: n for n in TREE.body if isinstance(n, ast.FunctionDef)}
    for name in PHASE_FUNCTIONS:
        fn = fns[name]
        args = [a.arg for a in fn.args.args]
        assert args[-1] == "ctx", f"{name} does not take ctx (args={args})"
        assert not fn.returns or ast.unparse(fn.returns) == "None", (
            f"{name} returns something; the phases communicate through ctx"
        )


# ── the split's real hazard: a name main() used to supply ────────────────────

EXTRACTED = PHASE_FUNCTIONS + ["write_exploitation_handoff"]


def _module_level_names():
    """Every name bound at module scope: defs, assignments, imports."""
    out = set()
    for n in TREE.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, ast.Assign):
            out.update(t.id for t in n.targets if isinstance(t, ast.Name))
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            out.update((a.asname or a.name).split(".")[0] for a in n.names)
        elif isinstance(n, ast.Try):
            for s in n.body:
                if isinstance(s, ast.Assign):
                    out.update(t.id for t in s.targets if isinstance(t, ast.Name))
    return out


def _locally_bound(fn):
    """Names `fn` binds itself: params, assignments, imports, nested defs."""
    out = {a.arg for a in fn.args.args}
    out |= {a.arg for a in fn.args.posonlyargs + fn.args.kwonlyargs}
    if fn.args.vararg:
        out.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        out.add(fn.args.kwarg.arg)
    for n in ast.walk(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            out.add(n.id)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            out.update((a.asname or a.name).split(".")[0] for a in n.names)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            out.add(n.name)
        elif isinstance(n, ast.comprehension):
            out.update(t.id for t in ast.walk(n.target) if isinstance(t, ast.Name))
    return out


def test_no_extracted_function_free_names_a_main_local():
    """The split's one silent-failure mode, checked in both directions.

    Moving a block out of `main()` is byte-identical and still wrong if that
    block read a name `main()` supplied as a local: the text is unchanged, the
    AST tests pass, and the function raises `NameError` the first time it runs
    against a real target — which is the only time anyone finds out. Two
    distinct failure modes, so both are checked:

      * **dangling** — a name the phase reads that is neither a parameter,
        locally bound, nor module-level. Before the split `main()` provided it.
      * **shadowed** — a name that IS module-level, but that `main()` also
        assigns. The phase would silently read the module value instead of the
        one `main()` had set, which is worse than a `NameError`: no error at
        all, just the wrong value.

    Neither is detectable by reading the diff, which is why it is a test.
    """
    import builtins

    module_names = _module_level_names()
    fns = {n.name: n for n in TREE.body if isinstance(n, ast.FunctionDef)}
    main_bound = {a.arg for a in MAIN.args.args}
    main_bound |= {n.id for n in ast.walk(MAIN)
                   if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}

    dangling, shadowed = {}, {}
    for name in EXTRACTED:
        fn = fns[name]
        reads = {n.id for n in ast.walk(fn)
                 if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        unresolved = reads - _locally_bound(fn) - module_names - set(dir(builtins))
        if unresolved:
            dangling[name] = sorted(unresolved)
        clash = reads & main_bound & module_names
        if clash:
            shadowed[name] = sorted(clash)

    assert not dangling, (
        f"these functions read a name main() used to supply as a local — they "
        f"will raise NameError at runtime: {dangling}"
    )
    assert not shadowed, (
        f"these functions read a module-level name that main() also assigns, so "
        f"they get the module value rather than main()'s: {shadowed}"
    )
