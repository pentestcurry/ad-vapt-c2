# ad-vapt-c2

A Next.js dashboard ("C2" panel) that drives three standalone Python engines
against an Active Directory environment:

| Engine | Chains | Purpose |
|---|---|---|
| `recon.py` | — | Host discovery, service enumeration, AD structure |
| `phase2a_initial_exploitation.py` | A–I | Credential acquisition, relay, escalation |
| `phase2b_post_exploitation.py` | J–R | Credential dumping, Kerberoasting, lateral movement |

Results stream back to the browser over SSE, are persisted through Prisma into
SQLite, and can be summarised into an engagement report by a local Ollama model.

**Scope.** This is an assessment tool for networks you are authorized to test.
It token-authenticates the single operator — see [Security posture](#security-posture).

---

## Requirements

- Node.js 20+
- Python 3.9+ (3.11 recommended)
- SQLite (via Prisma; no external database server)
- Ollama, for the optional AI analysis features
- The external tools the engines shell out to — `nmap`, `nxc`/NetExec,
  `impacket` (secretsdump, GetUserSPNs, …), `crackmapexec`, `hashcat`, `bloodhound-python`.
  `check_tool()` reports which are present.

## Install

```bash
npm install
pip install -e ".[dev]"        # or: pip install -r requirements.txt

cp .env.example .env           # set DATABASE_URL
npx prisma db push             # create the SQLite schema
npx prisma generate
```

## Run

```bash
npm run dev                    # http://localhost:3000
```

Set the engine paths and Ollama endpoint under **Settings** before the first
run. `scriptsDir` must contain the three `.py` files; `outputBaseDir` is where
engagement artifacts are written.

## Tests

```bash
npm run typecheck        # tsc --noEmit
npm test                 # vitest — path containment, SSRF allowlist, redaction/token/probe/raw-store, ANSI tokenizer
pytest                   # python — redaction, exec layer, state round-trip, package layout, recon structure
ruff check .             # warn-only: 40 pre-existing findings, not gating
npm run gui              # headless browser smoke check over all 8 pages (logs in with the session token)
```

The Python suite is the load-bearing one: credential redaction and command
exit-status handling are the two places where a silent regression turns into a
wrong security conclusion rather than a crash. All 40 ruff findings predate the
current work (27 `F541` f-strings with no placeholder, 5 `F841`, the rest in
`recon.py` and older test files); the `ad_vapt/` package and its layout tests are
clean.

The suite is verified on **both platforms it matters for** — Windows/Python 3.10
and Kali/Python 3.13 — because several tests are AST-based and `ast.unparse`
renders differently across versions. One did: an assertion compared the unparsed
text of a tuple assignment, and 3.10 parenthesizes the target where 3.13 does
not, so it passed on Windows and failed on Kali. Tests that need to pin a
statement's *shape* should compare the parsed nodes (or unparse the parts), never
the re-rendered text. `_use_utf8_console()` is verified to be a no-op on Linux,
where the streams are already UTF-8.

`npm run gui` needs the dev server already running (`npm run dev`). It loads
every page in headless Chromium and fails on any non-200, console error, failed
request, or a page that renders an empty shell; it also prints the dashboard's
stat tiles so a wrong number is visible without opening a screenshot. The
browser binary is kept in `.playwright/` and the shots in `.gui-shots/` — both
gitignored. It installs `chromium-headless-shell` (~196MB) rather than full
Chromium, since the check only ever runs headless. `npm run gui:only` skips the
download step when it is already there.

> Do not run `next build` while `next dev` is running. They share `.next/`, and
> the dev server starts returning 500s on every route until it is restarted.

## How a run flows

1. Create an engagement (a `ScanJob`).
2. **Recon** — the dashboard spawns `recon.py <subnet> --non-interactive`.
   `--non-interactive` matters: recon is spawned with piped stdin, and its
   subnet-selection prompt would otherwise block forever.
3. **Phase 2A** — consumes `recon_output/<run>/hosts.json`.
4. **Phase 2B** — consumes Phase 2A's state:
   ```bash
   python3 phase2a_initial_exploitation.py --recon-dir recon_output/<run>
   python3 phase2b_post_exploitation.py   --recon-dir recon_output/<run> \
                                         --state-file attack_output/<run>/attack_state.json
   ```
   `attack_state.json` carries every captured credential between the two, and
   is written owner-only (`0600`).
5. **Report** — merges phase output and, optionally, an Ollama summary.

---

## Security posture

This tool handles live credentials by design. The following are deliberate
decisions, not oversights.

### Single-operator token auth

All dashboard routes (API and pages) sit behind one shared session token. It
resolves, in order:

1. `AD_VAPT_SESSION_TOKEN` env override;
2. the token file the server generates on first run beneath
   `~/.local/state/ad-vapt-c2/session-token` (`0600`, dir `0700`).

`AD_VAPT_DISABLE_AUTH=1` turns the guard off for localhost smoke tests.
`npm run dev` additionally binds to `127.0.0.1` only, so the tool no longer
listens on the WSL/LAN-facing interface by accident.

The browser flow: an unauthenticated page fetch redirects to `/login`, whose
token field POSTs to `/api/auth/session` and exchanges the token for an
httpOnly `ad_vapt_session` cookie (30 days). Non-browser callers send the raw
token as `Authorization: Bearer <token>` (or `x-session-token`). Guards are in
`lib/auth.ts` — compare is timing-safe, comparisons hash both candidates first.
Rotating an existing token file requires a server restart (the resolved token
is cached for the process lifetime).

There is deliberately no user database, no per-user sessions, no password
hashing: this is a single-operator cockpit, and the shared token is the right
tool for that shape. Do not expose it on untrusted networks anyway — the token
has no expiry policy beyond the cookie age and no mfa — but a network peer
without the token can no longer execute or read.

### Known risks

These are documented rather than fixed, by agreement:

- **The verbatim run output lives unredacted on disk, on purpose.** Since
  wave 1, `PhaseRun.rawOutput` in the SQLite DB is **credential-redacted**
  (`lib/redact.ts`, port of the engines' `Logger._redact_credentials`): a leak
  of the DB no longer leaks secrets. The untouched bytes are persisted
  owner-only (`0600`) in `~/.local/state/ad-vapt-c2/raw/<run-id>.log`
  (override `AD_VAPT_RAW_DIR`), readable only through the reveal route
  `GET /api/phase-runs/[id]/raw` (auth'd, explicit). Anyone with read access
  to the state dir still has the engagement's raw output — there is no
  encryption at rest.

- **Credential artifacts on disk.** `attack_output/` and `recon_output/` hold
  DCSync hash dumps, cracked AS-REP passwords, and `credentials_summary.txt`.
  These are now created `0600`, but the directories themselves are not
  encrypted and are covered by `.gitignore` — do not commit them.

- **The Ollama URL is an SSRF surface.** It is fetched server-side by
  `/api/ollama-test` and `/api/analyze/*`. It is restricted to loopback and
  RFC1918; cloud metadata (`169.254.169.254` and the IPv4-mapped IPv6 form) is
  explicitly rejected. Public hosts are rejected. If you point this at a remote
  Ollama, that restriction must be revisited deliberately.

- **`/api/execute` spawns Python.** `scriptPath` is validated against exactly
  three known engines resolved inside the configured `scriptsDir`, and
  `pythonBin` is taken from settings, never from the request body. The
  interpreter stored in settings is also behaviour-verified before save
  (`verifyPythonBin`: shell names are refused outright, anything else must
  answer a `-c "print('python-ok')"` probe). Beneath that, an authenticated
  session is required in every route.

- **Database path mismatch.** `.env` uses `file:./prisma/dev.db` and
  `.env.example` uses `file:./dev.db`. Prisma resolves relative SQLite paths
  against the schema file's directory, so the `.env` value actually lands at
  `prisma/prisma/dev.db`. Both are ignored by git; this is noted so nobody
  spends an afternoon wondering where the data went.

---

## Architecture notes

- `lib/types.ts` is the single source of truth for types shared between the
  API routes and the pages. It was reconstructed from `prisma/schema.prisma`
  and the actual JSON contract in `lib/ollama.ts` — if a type looks odd, check
  what the route actually writes before "fixing" it.
- `lib/safe-path.ts` holds the only path-containment helper. Both the
  BloodHound and filesystem routes use it. A bare `startsWith` is **not**
  containment: `.../output_evil` passes a prefix check against `.../output`.
- `lib/ollama.ts` holds the SSRF allowlist for the Ollama endpoint.
- **`Settings.outputBaseDir` sets where recon results land.** Wave 1 forwards
  it to `recon.py --output-dir`, so the engines write their timestamped run
  directory beneath the operator-configured base instead of the compiled-in
  `./recon_output`. (An engine flag given without a value falls back to the
  builtin, and the setting continues to bound what the BloodHound and
  filesystem routes may read, via `lib/safe-path.ts`.) It must point at the
  same `recon_output/` the engines actually write to, or a run's artifacts
  will exist but be invisible to the UI. `GET /api/settings/check` reports
  whether the configured paths resolve on the machine running the dashboard.
- `app/api/execute/route.ts` is the spawn/attach bridge. The engine process is
  now owned by `lib/run-manager.ts`, which is detached from any single HTTP
  request: a page refresh or a dropped connection no longer kills a running
  engine. Consumers attach via `GET /api/phase-runs/[id]/stream` and can replay
  the buffered output after reconnecting; a run with no listener for 120 s is
  reaped as `ABORTED` (that grace window is a deliberate compromise — see
  ZERO_LISTENER_GRACE_MS). Explicit termination is
  `POST /api/phase-runs/[id]/kill` (SIGTERM → SIGKILL escalation). Live
  CRITICAL/HIGH findings are parsed from the stream (`lib/live-findings.ts`,
  reusing the `lib/parse-output.ts` extractors) and published to the single
  socket at `GET /api/events`, which the phase pages, shell drawer and
  engagement timeline now consume instead of polling.
- `CmdResult` (in both attack engines) is a `str` subclass that also carries
  the subprocess exit status. It subclasses `str` so the ~200 existing
  regex-matching call sites keep working unchanged; read `.ok` when the
  distinction between "the tool said no" and "the tool never ran" matters.
  **When adding a chain, check `.ok` before concluding a host is not
  vulnerable.**

### Payload & render contracts (optimization pass)

- **List endpoints are metadata-only.** `GET /api/phase-runs` and
  `GET /api/scans/[id]` no longer ship `PhaseRun.rawOutput` (several MB per
  run, and every page load used to pay for every run). The "N kb output" chip
  reads `PhaseRun.outputBytes`, written by `run-manager.finish()` (and by the
  PATCH route on manual writes); the body is lazy-fetched from
  `GET /api/phase-runs/[id]` when a terminal/parsed view or a report card is
  actually expanded. Rows that predate the column were backfilled with
  `LENGTH(CAST(rawOutput AS BLOB))`.
- **Streaming is coalesced.** Stdout/stderr chunks are buffered and flushed
  to React at ~10 fps (`STREAM_FLUSH_MS` in `contexts/shell-context.tsx`);
  terminal frames (exit/error) force an immediate flush so the final line is
  never delayed. Lines live in their own context (`useShellLines`), so
  high-rate output only re-renders the drawer — nav, pages and the realtime
  provider subscribe to the stable `useShell` value — and rows render through
  a `React.memo` component over immutable line objects.
- **`ansiToHtml` is a slice-based scan** (`lib/utils.ts`), pinned by
  `tests/ansi.test.ts`; the old per-character loop froze the UI on multi-MB
  buffers.
- **Indexes**: `PhaseRun(scanJobId, startedAt)` and `ScanJob(createdAt)` cover
  the list/rollup hot paths; Prisma `query` logging is off in dev.

### Known duplication

`phase2a` and `phase2b` were two forks of one codebase that drifted: ~2,400 of
~7,850 lines were byte-identical and 57 top-level functions were defined in
both. Neither was importable as a module, so every fix had to be applied twice
— and still existed in both copies.

That is now split. The shared infrastructure lives in `ad_vapt/`; the two
phase scripts keep their chains and their CLI and import the rest:

```
ad_vapt/
  constants.py    timeouts, limits, file-classification tables
  log.py          Logger, credential redaction, the `log` singleton
  state.py        BoundedSet, Credential, SharePermission, HostInfo, AttackState
  runner.py       CmdResult, run_cmd* / run_impacket_safe / check_tool
  util.py         path, auth-argument and /etc/hosts helpers
  persistence.py  save_state / load_phase2a_state
  secrets.py      credential extraction from downloaded share content
  parsers.py      load_recon_data and the _load_* family
  chains_shared.py  the chains both phases can run
```

7,850 → ~5,960 lines, and 57 duplicated functions → 9. `ad_vapt/` **must sit
next to the engine scripts** — `/api/execute` runs
`${settings.scriptsDir}/<engine>.py` with no working directory set, so copy the
directory into `scriptsDir` alongside the three `.py` files. A missing copy
exits 1 with a message saying exactly where it looked.

Two rules the split had to enforce, both easy to undo by accident:

- **Constants are read as `constants.CMD_TIMEOUT`, never imported by name.**
  `apply_timeout_scale` rebinds them at startup; a by-name import captures the
  pre-scale value and `--timeout` is silently ignored. The phase scripts
  forward them through a PEP 562 `__getattr__`, so `phase2a.CMD_TIMEOUT` still
  resolves — and still tracks the live value, which `tests/test_parsers.py`
  depends on.
- **Both phase scripts re-export the whole `ad_vapt` surface.** They used to
  define it; anything that imported `phase2a.Logger` or
  `phase2b.load_phase2a_state` still works, so the split is invisible from
  outside. That is why pyproject carries an `F401` per-file-ignore for them.

Neither rule fails a unit test when it is broken — a frozen constant still
*equals* its old value, and a dropped re-export only fails at whatever far-away
call site imported it. `tests/test_package_layout.py` asserts both structurally,
along with the module layering, the absence of import cycles, the absence of
unbound names, and the CLI surface the dashboard composes against.

Two fixes came out of the merge rather than being written for it. Phase 2B had
drifted local copies of the shared chains; its `chain_e1_dcsync` was missing the
`if not result.ok:` guard and would burn `state.dcsync_done` on a run that had
not actually succeeded, and its `_normalize_username` did not strip the nxc SMB
banner prefix. Both now use Phase 2A's versions.

### `recon.main()` is a dispatcher

`main()` was 359 lines — argparse, subnet selection, ~40 step calls, artifact
generation and the handoff, inside one 239-line `try`. It now calls six
`phase*` functions and `write_exploitation_handoff`, and is 152 lines.

The phases take `ctx` and return nothing; they communicate entirely through the
one shared mutable `ReconContext`. That is deliberate and is not a half-done
decomposition — threading results between them instead of through `ctx` is a
larger change than this was. The split is a reading aid and a place to hang
per-phase tests.

`--resume` is decided by a single `if start_step is None` inside `main()`, and
the *names* written to `.checkpoint.json` are the only record of how far a run
got. Two things about that are load-bearing and easy to undo:

- **The setup checkpoint is written before the resume gate, not inside it.**
  `phase0_attacker_setup` re-detects the local IP and rewrites the `"setup"`
  checkpoint on a resumed run too, which is what the pre-split code did.
- **There is a standing `FIX:` comment on that gate.** The old condition was
  `start_step is None or start_step == "setup"`, which made `--resume` skip all
  scanning whenever the checkpoint wasn't literally `"setup"`. The current
  behavior — always re-run every step, using the saved network map as context —
  is asserted in `tests/test_recon_main.py` so it can't quietly revert.

### Known gap: `--skip` documents 3 of 11 gated steps

`--skip` takes bare words (`--skip snmp web coercion`), not `--skip-<name>`
flags, and **nothing validates them**: an unrecognized word parses fine and
matches no gate, so it silently does nothing. The help string is the only place
a user learns the vocabulary, and it currently names three of the eleven gated
steps. Listing the rest is a one-line edit, but it changes recon's CLI output, so
it is left as a deliberate change rather than folded into a refactor.
`test_skip_gate_names_are_documented_in_the_help_text` records the current gap as
a floor, so it fails if the help text gets *worse* — it does not block the fix.

