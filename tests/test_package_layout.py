"""
Structural tests for the `ad_vapt` package and the two phase engines.

`phase2a` and `phase2b` used to be two copies of one codebase. The split moved
~2,500 shared lines into `ad_vapt/`, and the two rules that split had to
enforce are both easy to break by accident, silently, from a later edit:

  1. Constants are read as `constants.CMD_TIMEOUT`, never imported by name.
     `apply_timeout_scale` rebinds them at startup, so a by-name import
     captures the pre-scale value and `--timeout` stops doing anything.
  2. The phase scripts re-export the package surface, so `phase2a.Logger` and
     friends still resolve. Drop one and the failure is an AttributeError in
     whatever was importing it — possibly years from here.

Neither shows up as a failing unit test, so both are asserted structurally.
"""

import ast
import builtins
import importlib
import io
import re
import shutil
import subprocess
import sys
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "ad_vapt"
ENTRY = "phase2a_initial_exploitation"
ENTRY_B = "phase2b_post_exploitation"

MODULES = sorted(p.stem for p in PKG.glob("*.py"))

# Rebound at startup by `apply_timeout_scale`; reading one by name freezes it.
LATE_BOUND = {
    "CMD_TIMEOUT", "SPRAY_TIMEOUT", "DCSYNC_TIMEOUT", "BLOODHOUND_TIMEOUT",
    "LATERAL_TIMEOUT", "SHARE_DOWNLOAD_TIMEOUT", "DEFAULT_TIMEOUT",
    "MAX_FILE_SIZE", "MAX_DOWNLOAD_SIZE", "MAX_BOUNDED_SET_SIZE",
    "BINARY_EXTENSIONS", "BINARY_MIME_PREFIXES", "SENSITIVE_FILE_PATTERNS",
    "SKIP_SHARES", "WORKGROUP_NAMES", "VERSION", "BANNER",
}

# The layering the package is built on. A module may only import from these.
ALLOWED_DEPS = {
    "constants": set(),
    "log": set(),
    "state": {"constants"},
    "runner": {"constants", "log", "state"},
    "util": {"log", "runner", "state"},
    "persistence": {"log", "state", "util"},
    "secrets": {"constants", "log", "state"},
    "parsers": {"constants", "log", "runner", "state", "util"},
    "chains_shared": {"constants", "log", "runner", "state", "util", "secrets",
                      "parsers", "persistence"},
    "__init__": set(),
}


def source(module: str) -> str:
    return (PKG / f"{module}.py").read_text(encoding="utf-8")


# Module attributes that existed only as a side effect of the old top-level
# import block — `phase2a.subprocess`, `phase2a.json`, `phase2a.List`. Never
# API, and hoisting the imports into `ad_vapt` is what made the surface honest
# about which names are real. Excluded from the re-export contract below.
IMPORT_ARTIFACTS = (
    set(sys.stdlib_module_names)
    | {
        "annotations", "constants",          # the package + the rewrite's target
        "dataclass", "field", "default_factory",  # dataclasses helpers
        "OrderedDict", "Flag", "auto",              # collections / enum helpers
        "Path",                                     # pathlib, not a module name
        "List", "Dict", "Set", "Tuple", "Optional", "Any", "Union",  # typing
        "HAS_FCNTL", "fcntl",                # the Windows-guarded process-group flag
    }
)

# Single-underscore names that predate the split and are therefore part of the
# frozen `phase2a.*` surface. Private names added *after* the split are not — see
# test_entry_reexports_the_package_surface. Kept explicit rather than matching on
# a prefix, so a genuinely dropped re-export still fails.
RE_EXPORTED_PRIVATE = {
    "_normalize_username",   # util
    "_parse_services",       # util
    "_check_potfile", "_discover_domain_from_smb", "_find_impacket",
    "_generate_all_hostname_variations", "_load_domain_info", "_load_existing_creds",
    "_load_hosts", "_load_hosts_from_nmap", "_load_hosts_from_nxc",
    "_load_relay_targets", "_load_users", "_print_recon_summary",  # parsers
    "_log", "_redact_credentials",                                   # log
    "_kill_process_group",                                          # runner
    "_merge_state", "_sanitize_for_log",                            # persistence
}


def _bound(body, out):
    """Names bound at this level, descending into guarded `try`/`if`."""
    for n in body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                out.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, ast.Assign):
            out.update(t.id for t in n.targets if isinstance(t, ast.Name))
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            out.add(n.target.id)
        elif isinstance(n, ast.Try):
            _bound(n.body, out)
            for h in n.handlers:
                _bound(h.body, out)
            _bound(n.orelse, out)
        elif isinstance(n, (ast.If, ast.For, ast.While, ast.With)):
            _bound(n.body, out)
            _bound(n.orelse, out)


def _locals(fn):
    """Names bound anywhere inside a function: args, stores, globals, handlers."""
    out = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.arg):
            out.add(n.arg)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            out.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                out.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, ast.ExceptHandler) and n.name:
            out.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            out.update(n.names)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if item.optional_vars is not None:
                    out.update(x.id for x in ast.walk(item.optional_vars)
                               if isinstance(x, ast.Name))
    return out


def _reads(node):
    return {n.id for n in ast.walk(node)
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}


def _fstring_fields(text):
    """Yield the expression part of each `{...}` field of an f-string token."""
    i, n = 0, len(text)
    while i < n:
        if text[i] == "{":
            if text[i:i + 2] == "{{":
                i += 2
                continue
            depth, j = 1, i + 1
            while j < n and depth:
                depth += {"{": 1, "}": -1}.get(text[j], 0)
                j += 1
            yield text[i + 1:j - 1].split("!")[0].split(":")[0]
            i = j
            continue
        i += 1


# A late-bound name in a field expression, not already `constants.`-qualified.
_BARE_IN_FIELD = re.compile(
    r"(?<![.\w])(" + "|".join(sorted(LATE_BOUND)) + r")\b"
)


def _bare_constants(text):
    """Late-bound constants read without the `constants.` prefix.

    Before Python 3.12 an f-string is a single STRING token, so its fields never
    reach the token stream. They are matched by regex instead — a rewrite that
    skipped them is exactly the kind of miss that leaves `--timeout` quietly
    dead, and `f"limit reached ({MAX_DOWNLOAD_SIZE} bytes)"` is real.
    """
    hits = []
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.STRING and tok.string[:1] in "fF":
            for field in _fstring_fields(tok.string):
                hits += [(m.group(1), tok.start[0]) for m in _BARE_IN_FIELD.finditer(field)]
            continue
        if tok.type != tokenize.NAME or tok.string not in LATE_BOUND:
            continue
        if tok.line[:tok.start[1]].rstrip(" \t").endswith("."):
            continue
        if tok.line[tok.end[1]:].lstrip().startswith("."):
            continue
        if tok.line[:tok.start[1]].strip().startswith(("global", "nonlocal")):
            continue
        hits.append((tok.string, tok.start[0]))
    return hits


# ── the package ──────────────────────────────────────────────────────────────

def test_every_module_imports():
    """The engines used to be un-importable on Windows because of `fcntl`.

    They are not any more, but a package with nine modules has nine chances to
    reintroduce that, and the symptom is a traceback at spawn time.
    """
    for module in MODULES:
        if module == "__init__":
            continue
        importlib.import_module(f"ad_vapt.{module}")


def test_no_cycles():
    """A cycle in the layering would import-order-dependently explode."""
    graph = {}
    for module in MODULES:
        deps = set()
        for node in ast.walk(ast.parse(source(module))):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                deps.add(node.module)
        graph[module] = deps

    seen, stack = set(), set()

    def visit(n):
        if n in stack:
            pytest.fail(f"import cycle through {n!r}")
        if n in seen:
            return
        seen.add(n)
        stack.add(n)
        for d in graph.get(n, ()):
            visit(d)
        stack.discard(n)

    for module in MODULES:
        visit(module)


def test_imports_stay_within_the_declared_layering():
    """Guards a new module from reaching sideways.

    `state` importing `util`, or `runner` importing `parsers`, would close a
    cycle the moment the next edit added the other direction.
    """
    for module in MODULES:
        if module == "__init__":
            continue
        allowed = ALLOWED_DEPS[module]
        actual = set()
        for node in ast.walk(ast.parse(source(module))):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                actual.add(node.module)
            elif isinstance(node, ast.ImportFrom) and node.level == 1 and node.names:
                # `from . import constants`
                actual.update(a.name for a in node.names)
        extra = actual - allowed
        assert not extra, (
            f"ad_vapt/{module}.py imports {sorted(extra)}, which is outside its "
            f"declared layer (may only import {sorted(allowed) or 'nothing'})"
        )


@pytest.mark.parametrize("module", [m for m in MODULES if m != "__init__"])
def test_no_unresolved_names(module):
    """Every name a module reads must be bound, imported, or a builtin.

    A module that is missing an import still parses and still passes the test
    suite until something happens to reach the line that used it.
    """
    tree = ast.parse(source(module))
    own = set(dir(builtins))
    _bound(tree.body, own)

    unresolved = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            unresolved |= _reads(node) - own - _locals(node)
        else:
            unresolved |= _reads(node) - own
    unresolved -= LATE_BOUND          # reached as `constants.X`
    unresolved.discard("constants")  # the module the rewrite routes them through

    assert not unresolved, (
        f"ad_vapt/{module}.py reads names nothing binds: {sorted(unresolved)}"
    )


@pytest.mark.parametrize(
    "path",
    [PKG / f"{m}.py" for m in MODULES if m != "constants"] + [ROOT / f"{ENTRY}.py",
                                                               ROOT / f"{ENTRY_B}.py"],
    ids=lambda p: p.stem,
)
def test_constants_are_read_through_the_module(path):
    """No bare `CMD_TIMEOUT`. See the module docstring for why this matters."""
    hits = _bare_constants(path.read_text(encoding="utf-8"))
    assert not hits, (
        f"{path.name} reads a late-bound constant by name, which freezes it at "
        f"its pre-scale value and makes --timeout a no-op: {hits}"
    )


# ── the re-export contract ───────────────────────────────────────────────────

@pytest.mark.parametrize("entry", [ENTRY, ENTRY_B])
def test_entry_reexports_the_package_surface(entry):
    """`phase2a.Logger` must still resolve.

    These scripts used to *define* everything they now import. The test suite
    imports them by module name, and so may anything else written against them.
    """
    phase = importlib.import_module(entry)

    missing = []
    for module in MODULES:
        if module in ("__init__", "constants"):
            continue
        pkg = importlib.import_module(f"ad_vapt.{module}")
        for name in vars(pkg):
            if name.startswith("__") or name in IMPORT_ARTIFACTS:
                continue
            if name.startswith("_") and name not in RE_EXPORTED_PRIVATE:
                # A single-underscore name is module-private unless it predates the
                # split, in which case it is part of the frozen surface and must
                # keep resolving. New private helpers (`_IFACE_RE`, `_IPV4_RE`)
                # are implementation detail and are deliberately not re-exported.
                continue
            if not hasattr(phase, name):
                missing.append(f"{module}.{name}")

    assert not missing, f"{entry} no longer re-exports: {sorted(missing)}"


@pytest.mark.parametrize("entry", [ENTRY, ENTRY_B])
def test_forwarded_constants_are_live(entry):
    """`phase2a.CMD_TIMEOUT` must follow `apply_timeout_scale`, not shadow it.

    PEP 562 `__getattr__` resolves at read time, which is the whole reason the
    forwarding is not a by-name import. `tests/test_parsers.py` reads these
    back off the module; a frozen copy would make that test assert a lie.
    """
    from ad_vapt import constants

    phase = importlib.import_module(entry)
    base_default = phase.DEFAULT_TIMEOUT
    base_cmd = phase.CMD_TIMEOUT

    phase.apply_timeout_scale(base_default * 2)
    try:
        assert phase.CMD_TIMEOUT == base_cmd * 2
        assert phase.DEFAULT_TIMEOUT == base_default * 2
        assert phase.CMD_TIMEOUT == constants.CMD_TIMEOUT
    finally:
        phase.apply_timeout_scale(base_default)

    assert phase.CMD_TIMEOUT == base_cmd


def test_cli_surface_is_intact():
    """Both engines must still answer for every flag the dashboard builds.

    `app/(dashboard)/exploitation/phase2a/page.tsx` composes `cliArgs` by hand;
    a renamed or dropped argument breaks the run at spawn time, not at import.
    """
    for entry, expected in (
        (ENTRY, ["--recon-dir", "--skip-spray", "--skip-bloodhound", "--skip-relay",
                 "--skip-lateral", "--chains", "--max-cascade", "--iface", "--timeout"]),
        (ENTRY_B, ["--recon-dir", "--state-file", "--chains", "--max-cascade",
                   "--iface", "--timeout"]),
    ):
        out = subprocess.run([sys.executable, str(ROOT / f"{entry}.py"), "--help"],
                             capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stderr
        for flag in expected:
            assert flag in out.stdout, f"{entry} no longer accepts {flag}"


def test_undefined_names_lint_clean():
    """F821 is the one ruff rule that would catch a broken split.

    This project is warn-only, so assert the specific rule rather than a count
    — F401 and I001 are legitimately noisy in the re-export headers.
    """
    ruff = shutil.which("ruff")
    if not ruff:
        pytest.skip("ruff not installed")
    targets = [str(PKG)] + [str(ROOT / f"{ENTRY}.py"), str(ROOT / f"{ENTRY_B}.py")]
    out = subprocess.run([ruff, "check", "--select", "F821", "--output-format", "concise", *targets],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, f"undefined names:\n{out.stdout}"
