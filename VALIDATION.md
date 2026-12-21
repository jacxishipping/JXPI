# Executed validation and remaining work

This is a working local JXPI 0.1.0 implementation, with explicitly bounded analysis.
It does not claim complete production language coverage or a completed user-level
installation in these sessions.

Validation covers two executed sessions: the original Windows session below and
a Linux session on 2026-12-18 at commit
`bd55dcfa693126d133dbccd5b262dff8b2e16a86`, including a permissions fix made
during that Linux work, a separate scratch Tree-sitter runtime check the
same day, and follow-up extraction fixes executed on Linux on 2026-12-19
(run-005) and 2026-12-21 (run-006, base `dcfd98b`) (see "Linux validation").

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
- Remaining bounded limitations of the syntax-level extractor
  at that point — namespace-scope method classification,
  operator overloads, C++ `enum_specifier`, Ruby
  module/singleton methods, JS arrow functions, and the
  8-layer declarator bound — are addressed by the run-006
  change below (namespace pre-scan classification, operator
  and conversion-operator extraction, gated enums, Ruby modules
  and singletons, JS/TS function bindings, depth bound raised
  to 32). The residuals that remain after run-006 are listed
  under "Known limitations from the Linux work".

### Tree-sitter extraction follow-ups and JXPI_HOME absolutization (2026-12-21, run-006)

The bounded limitations listed at the end of the run-005 section
above are addressed in the accompanying change, each with
regression tests asserting the Tree-sitter path directly
(`tree_sitter_parse()`, confidence 0.75) and skipping cleanly
when the pack is absent. Base is merged `main` at `dcfd98b`
(PR #1). The parser revision is bumped to `jxpi-3`, so the first
rescan of an existing index reparses every file once and picks
up the new symbols; a rescan-invalidation test proves the
stale-revision path.

- **C/C++ enums, operators, prototypes, namespaces, templates,
  depth (F1, F5–F9).** `enum_specifier` extracts as `enum`
  behind a body-or-forward gate, so elaborated use sites
  (`enum Color c;`, `void f(enum Color e)`) add no duplicate
  and the bogus heuristic enum named `class` is gone. Operator
  overloads extract via the `operator_name` leaf and conversion
  operators via `operator_cast` (`S.operator int`, including
  `operator const char*`). Prototypes (`declaration` /
  `field_declaration`) extract under an innermost-function-
  declarator rule that still excludes function-pointer variables
  (`int (*fp)(int);` yields no symbol); multi-declarator,
  friend, block-scope, and template prototypes follow the same
  rule. Declaration/definition pairs deduplicate
  definition-preferred on qualified name + kind + normalised
  parameters + trailing qualifiers + template arguments, so
  overloads (`m()` vs `m(int)`, `const`/`&`/`noexcept`
  variants) survive while redeclarations collapse to one
  symbol; east-const spellings (`const S&` vs `S const&`)
  normalise to the same key and merge. Namespaces are
  non-emitting parent scopes (`N.f`, `N.M.f`, `N.User`, C++17
  `namespace A::B::C`), and a pre-scan of namespace/class paths
  classifies qualified definitions: namespace free functions
  stay `function` (`N::g`), known class scopes stay `method`
  (`User::login`, `N.User.login`), unknown scopes keep the
  previous `method` fallback. `union_specifier` extracts as
  `class` behind the same gate as enums. Template scopes strip
  to the type name at every level (`Box<T>::get` → `Box.get`,
  matching the class symbol for DEFINES joins), and
  template-function specialisations (`f<int>`) extract as `f`.
  Both declarator bounds rise from 8 to 32 (12-pointer
  declarators and 10-deep qualified scopes extract; beyond the
  bound still degrades to no symbol), and an empty qualified
  name (`void A::() {}`) emits nothing.
- **Ruby modules and singletons (F2).** `module` extracts under
  a new `module` kind (schema-safe; modules do not enter the
  MCP classes tool or architecture class claims) and parents
  its subtree (`M.make`, `M.C`, `M.C.build`). Singleton methods
  extract as methods with receiver qualification
  (`def self.make`, `def C.make` → `C.make`,
  `def Foo.make` → `Foo.make`). `Outer::Inner` class/module
  names normalise to qualified `Outer.Inner` with leaf name
  `Inner`.
- **JS/TS function bindings (F3).** Arrow, function-expression,
  and generator bindings extract: `variable_declarator`
  bindings as functions (`f`, exported `g`, TS `fetchUser`,
  nested `outer.inner`), class fields (`field_definition` /
  `public_field_definition`) and object-literal `pair` values
  as methods (`C.field`, `#priv` verbatim as `C.#priv`).
  Parenthesised values unwrap; destructuring, ternary/call/
  member values, string/computed names, and type-only fields
  emit nothing. Abstract classes extract as `class`, and
  `abstract_method_signature` / `method_signature` as methods
  (`I.go`); function-typed `property_signature` stays
  unmapped. CommonJS assignment exports
  (`exports.f = () => {}`) remain unmapped (see Known
  limitations); the object-literal form
  (`module.exports = { g: () => 1 }`) extracts via `pair`.
- **Rust impls and traits (F4).** `impl_item` is a
  non-emitting parent scope, so impl methods qualify and
  classify as methods (`S.run`, generic `Box.get`, scoped
  `a.Box.get`, `str.go`, `i32.fmt`); unresolvable impl types
  (tuples, slices) fail closed to bare functions. Trait
  signatures extract as methods (`T.go`, defaults `T.def`);
  the same node in an `extern "C"` block extracts as a
  function, not a method.
- **Same-line duplicate guard (R-1).** After prototype dedup
  the Tree-sitter path collapses duplicate
  `(qualified_name, start_line)` symbols keeping the first in
  document order (definition preference from dedup still wins
  for same-line declaration/definition pairs). This guarantees
  the schema `UNIQUE(file_id, qualified_name, start_line)`
  invariant the indexer relies on; multi-line overloads are
  unaffected.
- **`JXPI_HOME` absolutization (F10).** `default_home()` now
  returns `Path(...).expanduser().absolute()` for `JXPI_HOME`,
  mirroring `no_links()`; storage validation still rejects
  in-repository and symlinked destinations (see Known
  limitations).
- Suite after the fixes: **145 passed** with parsers
  installed; **39 passed, 106 skipped** without. Base
  `dcfd98b`: 38 passed / 34 passed + 4 skipped. The delta is
  107 new tests (95 implementation tests, 5 security
  return-loop tests, 2 C++17-namespace/deep-class tests, 5
  same-line tests): with parsers 38 + 107 = 145; without, 5
  new non-Tree-sitter tests pass and 102 new Tree-sitter
  tests skip (39 passed, 4 + 102 = 106 skipped). Ruff check
  and format clean; test-gap covered=2, gap=0. Fail-before:
  89 of the 95 implementation tests fail on `dcfd98b`; the
  other 6 are guards that pass on the base by design
  (40-pointer bound, empty qualified name, unknown-scope
  method fallback, CommonJS assignment exclusion, absolute
  `JXPI_HOME` unchanged, repository-internal `JXPI_HOME` still
  rejected). The 5 same-line tests fail before the collapse
  fix (duplicate keys / scan `IntegrityError`) and pass after.
- Independent verdicts: QA **PASS** (full suite both
  configurations, probe re-run, symbol-loss diff, fail-before
  re-verified in scratch); security **PASS after 1 return
  loop** (initial FAIL on a cubic namespace pre-scan and
  unbounded dedup/Ruby recursion; remediation caps pre-scan
  prefix work at depth 64, bounds the parameter-skeleton
  recursion at 32 with a fail-safe dedup key, makes Ruby scope
  handling iterative, and catches `MemoryError` so
  pathological files degrade instead of escaping — re-audit
  PASS, with a C++17 three-segment namespace defect found in
  re-audit and fixed with its regression test); code review
  **APPROVE after 1 return loop** (initial REJECT on
  same-line duplicates crashing `Indexer.scan`; the collapse
  guard above plus 5 regression tests convert it to APPROVE).
  Broken-syntax degradation (confidence 0.4) is unchanged.
- Probe and symbol-loss: the 10-language probe via
  `tree_sitter_parse()` directly, extended with F1–F9
  samples, matches the expected symbols for every fix. The
  heuristic-vs-Tree-sitter loss diff is `lost=[]` except two
  bogus heuristic artifacts whose removal is the fix itself:
  the whitelisted F1 enum named `class` (heuristic regex
  matching `enum class`) and a heuristic `self` function
  (regex matching `def self`). Self-indexing JXPI itself
  yields an identical Python symbol set before and after
  (370 symbols, 48 files), confirming no Python-path
  regression.
- Benchmark (250 files, run 2 of 2; run 1 search samples were
  noisy): initial scan **0.942 s** (run-005: 0.939 s),
  unchanged **0.663 s** / 0 vectors, one-file **0.559 s** / 1
  vector, keyword **9.470 ms** (8.416), semantic **10.317 ms**
  (9.88), hybrid **12.225 ms** (12.065), peak RSS about
  **53.4 MiB**, database **1,245,184 bytes** (identical),
  integrity ok. No regression beyond run-to-run noise on this
  synthetic workload; not a monorepo claim.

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

- Tree-sitter extraction is syntax-level (`status="partial"`).
  After run-006 (2026-12-21) the remaining bounded limitations
  are:
  - CommonJS assignment exports (`exports.f = () => {}`,
    `module.exports = function() {}`) extract no symbol; the
    name lives in a member-expression assignment with several
    shapes. Declaration bindings and object-literal `pair`
    arrows (including `module.exports = { g: () => 1 }`) do
    extract.
  - A namespace free function whose namespace is declared only
    in a header (not in the parsed file) may stay classified
    `method` under the unknown-scope fallback; its qualified
    name is still correct. Namespaces declared in-file
    classify correctly.
  - Prototype/definition deduplication is per parsed file:
    cross-file declaration/definition pairs both survive as
    symbols.
  - Rust `mod` items do not qualify their contents
    (`mod m { impl S { … } }` yields `S.run`, not `m.S.run`),
    and trait associated types/constants extract no symbol.
  - TypeScript parameter properties
    (`constructor(private f = () => 1)`) and string-named or
    computed field/signature names extract no symbol.
  - `class`/`struct` specifier use sites still emit duplicate
    class symbols qualified by the enclosing function
    (`void f(struct S* s)` also yields `f.S`); this predates
    run-006 (identical on `dcfd98b`) — the body-or-forward
    gate was applied to enums and unions only.
  - Same-line overloads collapse to the first symbol: the
    schema `UNIQUE(file_id, qualified_name, start_line)`
    cannot store two same-line symbols with one qualified
    name, so the parser keeps the first in document order
    (definition preference applied first). Overloads on
    distinct lines are all stored.
  - A `function_declaration` inside a JS class static block
    classifies as a method (`C.sf`); variable bindings in the
    same block stay functions (`C.sa`).
  - Ruby `class << obj` attributes its methods to the
    enclosing class (`class << self` correctly yields
    `C.via_sclass`).
  - Dedup normalisation is fail-safe where spellings differ
    beyond its rules: array parameters (`int x[3]`) versus
    pointer parameters (`int* x`) keep both symbols rather
    than merging. East-const spellings merge correctly
    (qualifier collection is position-independent;
    QA-verified `const S&` declaration with `S const&`
    definition yields one symbol, while `const` versus
    non-`const` and `S&` versus `S&&` stay distinct).
  - Pre-existing, outside the Tree-sitter path: same-line
    repeated Python uppercase constants (`FOO = 1; FOO = 2`)
    emit duplicate symbols and crash `Indexer.scan` with the
    same UNIQUE `IntegrityError`. Byte-identical on `dcfd98b`
    and untouched by run-006; extending the same-line
    collapse to the Python AST path is a follow-up candidate.
  - Pathological nesting degrades per symbol, never
    file-wide: declarator/scope bounds (32), the
    namespace/class classification sets (prefixes capped at
    depth 64 — beyond it, qualified-scope classification
    falls back to `method` while qualified names stay exact
    and direct definitions are unaffected), Ruby scope
    segments (iterative, capped at 4096), and a `MemoryError`
    handler that degrades the file to heuristic extraction
    instead of escaping. Namespace prefix joins and aggregate
    qualified-name storage remain quadratic in total
    characters at extreme depth (pre-existing emission cost),
    bounded by the file-size cap; the worst measured crafted
    case (a ~1 MiB, 50,000-deep namespace nest) parses in
    about 10 s on the validation VM.
  - Pre-existing grammar/error-tree residuals: a
    global-qualified member definition with a class return
    type absorbs the return type as a scope
    (`S ::S::make()` → `S.S.make`; identical on `dcfd98b`, a
    tree-sitter-cpp parse shape), and an unparenthesised Ruby
    scope receiver (`def M::C.build`) misparses under the
    pinned grammar to a `M.C` method at confidence 0.4 (the
    parenthesised form extracts correctly). A class
    specialisation member and its primary-template prototype
    share the stripped qualified name (`Box.get`) and
    deduplicate as one symbol.
- `default_home()` now absolutizes an explicit `JXPI_HOME`
  override itself (`expanduser().absolute()`, run-006 F10);
  `absolute()` does not resolve symlinks, and storage
  validation still rejects in-repository and symlinked
  destinations (security-audited, including relative `../`
  escapes and a symlinked `HOME`). The Windows
  `LOCALAPPDATA` empty-value guard was reviewed by inspection
  only; no Windows host exercised it.

## Acceptance status

| Capability | Implemented and tested here | Remaining limitation |
| --- | --- | --- |
| Initialization, registry, external SQLite, FTS5 | Yes | Permanent Windows LocalAppData location blocked (WinError 5); Linux external home exercised |
| Multiple repositories and cross-project retrieval | Yes | Validation includes JXPI and an explicit sample fixture |
| Python AST, declarations, static relationships | Yes | Dynamic behavior and full type resolution remain incomplete |
| Requested language classification | Yes | Rich language coverage requires more tested adapters |
| Tree-sitter | Partial — runtime tested on Linux (tree-sitter 0.25.2, language-pack 0.13.0; 10-language probe plus F1–F9 samples via `tree_sitter_parse()` directly, see "Tree-sitter runtime check" and the run-006 section); C/C++ declarator names, prototypes, operators including conversion operators, gated enums/unions, namespace-qualified classification, template stripping, Ruby classes/modules/singletons, JS/TS arrow/function/generator bindings, and Rust impl/trait methods extract after the 2026-12-19 and 2026-12-21 fixes (**145 passed** with parsers) | Bounded syntax-level extraction (see "Known limitations"): CommonJS assignment exports unmapped, header-only namespace functions may stay `method`, cross-file decl/def duplicates remain, Rust `mod` qualification absent, TS parameter properties and string/computed names unmapped, class/struct use-site duplicates pre-existing, same-line overloads collapse to first (DB UNIQUE limit), classification sets capped at depth 64; not runtime tested on Windows |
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
| Unix compatibility | Linux: Yes — executed (see "Linux validation"); empty/relative `XDG_DATA_HOME` ignored per the XDG spec after the 2026-12-19 fix; relative `JXPI_HOME` absolutized in `default_home()` (`expanduser().absolute()`) after the 2026-12-21 fix | macOS/BSD not exercised; Windows modes unchanged by the POSIX fix; directory/database permissions (0700/0600) verified on Linux after the fix above; storage validation still rejects in-repository and symlinked destinations |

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
