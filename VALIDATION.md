# Executed validation and remaining work

This is a working local JXPI 0.1.0 implementation, with explicitly bounded analysis.
It does not claim complete production language coverage or a completed user-level
installation in these sessions.

Validation covers two executed sessions: the original Windows session below and
a Linux session on 2026-12-18 at commit
`bd55dcfa693126d133dbccd5b262dff8b2e16a86`, including a permissions fix made
during that Linux work and a separate scratch Tree-sitter runtime check the
same day (see "Linux validation").

## Environment (Windows, original session)

Windows build 26100; Python 3.12.7; SQLite 3.45.3 with FTS5; MCP Python SDK 1.30.0;
Codex CLI 0.172.0. About 138 GiB of disk was available at initial inspection.
The original workspace was empty and had no Git repository.

## Executed checks (Windows, original session)

- `python -m pytest tests -q -p no:cacheprovider --tb=short`: **23 passed, 1 skipped**.
  The skipped fixture requires Windows symlink creation permission. File size,
  traversal, exclusions and external-storage rejection have independent tests.
  Note: at commit `bd55dcf` the shipped suite collects 32 tests, so this
  23 passed / 1 skipped figure predates the 8 regression tests added in
  `bd55dcf`; see
  the Linux results below for the count at `bd55dcf`.
- `python -m ruff check src tests scripts`: passed; source formatted with Ruff.
- Skill creator `quick_validate.py src/jxpi/skill`: passed.
- A real stdio MCP server was started with the SDK client. Initialize, tool listing,
  all **39 tools**, writes, strict input rejection, limits and forbidden paths were
  exercised. The process was stopped after the test; no background service or
  listener is claimed to remain running.
- Wheel build and local `.venv/Scripts/jxpi.exe` installation succeeded using the
  already available packages and a process-local Windows temporary-mode workaround.
- Actual self-indexing, a separate sample repository, cross-project search, local
  LSA inference, source freshness, architecture evidence and integrity were checked.
- Isolated skill/MCP/global-instruction installation, existing configuration backup,
  idempotency, collision rejection and both skill helper scripts were exercised.
- Secret exclusion/redaction, FTS5, API/ORM/SQL declarations, static graph, file
  changes/renames/deletions, Git branch detection, transactional failure recovery,
  investigation/decision persistence, polling reconciliation and backup/restore pass.

The SQLite online backup connection initially remained open on Windows; explicit
connection closure fixed it. A Git subprocess inherited the MCP input stream and
blocked graph retrieval; using DEVNULL for Git stdin fixed the real protocol test.
Windows log handles are now closed when switching data homes. These findings were
verified through executed tests rather than simulated results.

## Measured performance (Windows, original session)

Synthetic workload: 250 short Python modules, two parser workers, local disk,
real LSA training/inference. Latest scan **3.188 s**; unchanged scan **1.781 s**
with **zero** embeddings regenerated; one-file modification **1.954 s** with exactly
**one** vector regenerated. Median five-query latency: keyword **317.338 ms**,
semantic **304.265 ms**, hybrid **591.158 ms**. Peak process RSS about **49.1 MiB**;
database **1,249,280 bytes**. Integrity passed. These measurements do not establish
performance for arbitrary large monorepositories.

The machine-readable performance, security, architecture and operational reports
are written under the external validation data home's `exports/` directory.

## Operational paths (Windows, original session)

- Source: `C:/Users/Administrator/Documents/GitHub/JXPI`.
- Installed local CLI: `.venv/Scripts/jxpi.exe` in that source checkout.
- Actual working validation database:
  `C:/Users/Administrator/AppData/Local/Temp/JXPI-Validation/database/knowledge.db`.
- Reports: `C:/Users/Administrator/AppData/Local/Temp/JXPI-Validation/exports/`.
- Isolated Codex skill/config/global instructions:
  `C:/Users/Administrator/AppData/Local/Temp/JXPI-Codex-Validation/`.

Temporary storage is operational but can be cleared by the OS. It is not the
requested permanent LocalAppData installation. The permanent installation attempts
returned WinError 5 for `%LOCALAPPDATA%/JXPI` and
`~/.agents/skills/project-intelligence`. The user's existing Codex configuration
was not replaced. Package downloads were refused by network restrictions; no
pretrained embedding model was downloaded.

## Linux validation (2026-12-18)

Executed on a Linux VM (Python 3.12.3 in an isolated virtualenv) against
commit `bd55dcfa693126d133dbccd5b262dff8b2e16a86`, with the data home outside
the checkout. The run-002 virtualenv had no Tree-sitter parsers installed and
no pretrained model was downloaded in any session; the Tree-sitter runtime
was exercised separately the same day in a scratch copy (see "Tree-sitter
runtime check" below).

### Executed checks on Linux

- `python -m pytest`: **32 passed, 0 skipped** (independently re-run: 32 passed).
  The symlink-protection test that skips on Windows executes on Linux, where
  symlink creation succeeds, and passes. The 32-test count at this commit
  includes 8 regression tests in `tests/test_regressions.py`, which is why it
  differs from the 23 passed / 1 skipped recorded above.
- `python -m ruff check src tests scripts`: all checks passed (Ruff 0.17.8).
- `jxpi doctor`: ok — integrity ok, FTS5 ok, schema v2, watchdog present,
  Tree-sitter absent in the run-002 virtualenv, sentence-transformers absent.
- Self-index: 48 files, 237 symbols, 3,121 relationships, 144 LSA vectors,
  0 errors, 2.447 s.
- `jxpi security-check`: ok, 5/5 checks pass.
- MCP over stdio: 39 tools listed; health, verify, status, list, hybrid search
  and symbols exercised; a `../private` path and an over-limit request were
  correctly rejected.

### Permissions finding and fix

The Linux session found one deviation: `jxpi doctor` claims "directories
0700, database/backups 0600", but the storage root and intermediate
directories such as `indexes/` were created with the process-umask mode
(observed 770), because `Settings.initialize()` chmodded only leaf
directories. This is fixed in the accompanying change: initialization now
tightens the storage root and every intermediate directory between the
root and the known leaves to 0700 on POSIX (checking for symlinks before
each chmod and never chmodding the root's parent or ancestors; stray
user-created directories under storage are not tightened. The
check-then-chmod sequence is path-based, so a symlink swapped in between
check and chmod is not prevented — a known low-severity TOCTOU limitation
consistent with the existing `no_links` discipline), with a regression
test (`test_initialize_tightens_storage_directories`) that fails on the
unfixed code and passes after the fix. After the fix: **33 passed,
0 skipped**, Ruff clean; a fresh home and a deliberately loosened existing
home both end with every directory in the initialized tree at 0700 and
the database at 0600, with no data loss. The regression test is
POSIX-only (skipped on Windows, where the fix is gated off). Windows
permission behavior is unchanged by the fix and was not re-exercised in
this session.

### Tree-sitter runtime check (2026-12-18, scratch copy)

Run separately from run-002, in a scratch copy of pristine `bd55dcf` with a
fresh virtualenv; the run-002/run-003 checkout was not touched.
`pip install -e ".[parsers]"` resolved cleanly within the pyproject pins:
tree-sitter **0.25.2**, tree-sitter-language-pack **0.13.0**; `jxpi doctor`
then reports `tree_sitter_language_pack: true`.

- `test_csharp_uses_treesitter_when_installed`: **passed**, with its
  `parser == "tree-sitter"` assertion actually executing (without the pack
  installed, that assertion is conditionally bypassed).
- Full suite with parsers installed: **32 passed**, Ruff clean — the same
  count as pristine `bd55dcf` in run-002, so the suite still passes with
  the optional parsers installed. (33 passed is the count with the permissions fix above
  included; the two counts are not interchangeable.)
- Direct parse probe across 10 languages — all routed to Tree-sitter
  (`parser="tree-sitter"`, confidence 0.75, no errors): C# (`User`,
  `Authenticate`), JavaScript (`login`, `Session`), TypeScript (`Api`,
  `fetchUser`), Java (`Main`, `main`), Go (`main`), Rust (`main`,
  `Config`), Ruby (`authenticate`; class missed — see below), PHP (`User`,
  `authenticate`), C (none — see below), C++ (`User`; method missed — see
  below).
- Broken-syntax probe (malformed C#): correctly degraded — confidence
  dropped to 0.4 with "Syntax tree contains ERROR or missing nodes", and
  the class symbol was still recovered.

Two extraction gaps were found in the Tree-sitter path. Heuristic
declaration extraction runs only when Tree-sitter found no symbols at
all (`if not result.symbols`), so in files where Tree-sitter extracts
something — C++ `User`, Ruby `authenticate` in the probe — the missed
symbols remain missed:

1. **C/C++ function and method names are missed.** The Tree-sitter parser
   reads the symbol name via `child_by_field_name("name")`, but C/C++
   `function_definition` nodes carry the name inside a
   `function_declarator` (verified: the name field is `None`), so C's
   `main` and C++'s `authenticate` produce no Tree-sitter symbol.
2. **Ruby classes are missed.** Ruby's class node type is `class`, which is
   not in `NODE_KINDS` (it has `class_declaration`/`class_definition`);
   Ruby methods (`method`) are mapped and extract correctly.

Both are small, contained fixes (resolve the declarator chain for C-family
grammars; add `"class": "class"` plus an audit of other grammar node names
against `NODE_KINDS`). They were recorded as a candidate follow-up scope
and are fixed by the run-005 change below.

### Tree-sitter extraction and XDG fixes (2026-12-19, run-005)

The two extraction gaps above and the XDG relative-path edge below are
fixed in the accompanying change, each with a regression test that fails
on the unfixed code and passes after:

- C/C++ names are resolved through the declarator chain (bounded unwrap
  through function/pointer/parenthesized/reference/array declarators to
  an identifier leaf; `qualified_identifier` yields its final identifier
  plus a scope-qualified name, e.g. `User::login` → `User.login` as a
  method, nested `A::B::f` → `A.B.f`, bare `::f` → plain `f`).
  In-class definitions are reported as methods; destructors extract as
  `~User`. `NODE_KINDS` gains `class` (Ruby) and `class_specifier`
  (C++), confirmed by a grammar node audit on the pinned pack.
- `default_home()` now ignores empty or relative `XDG_DATA_HOME`
  values per the XDG Base Directory spec, falling back to
  `~/.local/share`; absolute values are honored unchanged.
- Suite after the fixes: **38 passed** with parsers installed;
  **34 passed, 4 skipped** without (the 4 Tree-sitter tests skip
  cleanly when the pack is absent). Ruff check and format clean.
  The 10-language probe now extracts C `main`, C++ class/methods, and
  Ruby class via Tree-sitter directly, with no heuristic losses;
  broken-syntax degradation (confidence 0.4) is unchanged.
- Remaining bounded limitations of the syntax-level extractor:
  qualified names are classified as methods even for namespace scopes
  (the grammar does not distinguish them syntactically), operator
  overloads and C++ `enum_specifier` extract no Tree-sitter symbol,
  Ruby `module`/singleton methods and JS arrow functions remain
  unmapped, and declarator chains deeper than the 8-layer bound
  degrade to no symbol rather than a wrong one.

### Measured performance on Linux

Same synthetic 250-file workload, different hardware (1.5 CPU / 6 GB VM), so
treat these as observed on this machine, not a monorepo guarantee: initial
scan **0.822 s**; unchanged scan **0.514 s** with zero vectors regenerated;
one-file modification **0.378 s** with one vector regenerated; median
keyword **9.29 ms**, semantic **10.696 ms**, hybrid **13.033 ms**; peak RSS about
**52.7 MiB**; database **1,245,184 bytes**. The lower search latencies
relative to the Windows figures reflect the different machine and workload
conditions, not a platform claim.

### Still untested

- Pretrained neural embeddings: `sentence_transformers` not installed;
  local LSA only.
- Watchdog live `Observer` event delivery and debounce: watchdog is installed
  on Linux, but the suite proves polling/reconciliation, not live events.
- Windows-only behavior (PowerShell installer, permanent-install WinError 5,
  `.venv/Scripts/jxpi.exe`) was not reproduced on Linux, by design.
- Large-monorepo performance: the benchmark is a bounded synthetic workload.

### Known limitations from the Linux work

- Tree-sitter extraction gaps (C/C++ function names, Ruby classes) and
  the XDG relative-path edge were fixed on 2026-12-19; see
  "Tree-sitter extraction and XDG fixes" above for the remaining
  bounded limitations (namespace-scope method classification, operator
  overloads, `enum_specifier`, Ruby module/singleton methods, JS arrow
  functions, declarator depth bound).
- A relative `JXPI_HOME` remains an explicit operator override that
  `Settings.load()` absolutizes against the working directory;
  storage validation still rejects in-repository and symlinked
  destinations. The Windows `LOCALAPPDATA` empty-value guard was
  reviewed by inspection only; no Windows host exercised it.

## Acceptance status

| Capability | Implemented and tested here | Remaining limitation |
| --- | --- | --- |
| Initialization, registry, external SQLite, FTS5 | Yes | Permanent Windows LocalAppData location blocked (WinError 5); Linux external home exercised |
| Multiple repositories and cross-project retrieval | Yes | Validation includes JXPI and an explicit sample fixture |
| Python AST, declarations, static relationships | Yes | Dynamic behavior and full type resolution remain incomplete |
| Requested language classification | Yes | Rich language coverage requires more tested adapters |
| Tree-sitter | Partial — runtime tested on Linux (tree-sitter 0.25.2, language-pack 0.13.0; 10-language probe, see "Tree-sitter runtime check"); C/C++ declarator names, Ruby classes, and C++ classes extract after the 2026-12-19 fix (38 passed with parsers) | Bounded syntax-level extraction: namespace scopes classify as methods, operator overloads and C++ `enum_specifier` extract no Tree-sitter symbol, Ruby module/singleton methods and JS arrow functions unmapped, declarator chains beyond 8 layers degrade to no symbol; not runtime tested on Windows |
| API/database extraction | Tested supported declarations | Comprehensive schemas, middleware, migrations and ORM relations remain partial |
| Architecture reports with evidence | Yes, all 20 topics | Unknowns remain where evidence is insufficient |
| Full-text and real semantic/hybrid search | Yes, LSA | Pretrained neural model not installed or tested |
| Investigation and decision memory | Yes | Test verification is the saving agent's recorded assertion |
| Incremental updates, recovery, polling, freshness | Yes | Watchdog live Observer delivery unproven (installed on Linux; polling/reconciliation is what is tested); syntax-tree edit reuse not implemented |
| Git metadata | Branch and dirty-source tests | Commit hash reading implemented; no user repository commits created |
| MCP | All 39 tools exercised over stdio on Windows; 39 listed with a subset exercised on Linux | Data payloads use a validated JSON envelope rather than a distinct typed model for every result row |
| Skill and global instruction policy | Bundle and isolated install verified | Live user installation blocked; Codex restart required afterward |
| Security check and SQLite integrity | Passed on actual validation data | Pattern-based secret detection and process-tree listener audit have stated limits |
| Backups/restoration | Yes | Filesystem protection; no application-level encryption |
| Unix compatibility | Linux: Yes — executed (see "Linux validation"); empty/relative `XDG_DATA_HOME` ignored per the XDG spec after the 2026-12-19 fix | macOS/BSD not exercised; Windows modes unchanged by the POSIX fix; directory/database permissions (0700/0600) verified on Linux after the fix above; relative `JXPI_HOME` remains an explicit override absolutized downstream |

## Finish the user-level installation

From a normal user terminal with package access or trusted offline wheels:

```powershell
cd C:\Users\Administrator\Documents\GitHub\JXPI
.\scripts\Install-JXPI.ps1 -AllowConfigUpdate
.venv\Scripts\jxpi register C:\Users\Administrator\Documents\GitHub\JXPI
.venv\Scripts\jxpi scan-all
.venv\Scripts\jxpi security-check
.venv\Scripts\jxpi codex verify
```

The installer backs up and appends to existing MCP/global-instruction configuration;
conflicting entries or changed skills are never replaced. Restart Codex afterward.
See [installation](docs/INSTALLATION.md) and [limitations](docs/LIMITATIONS.md).
