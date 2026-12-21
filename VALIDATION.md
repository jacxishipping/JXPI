# Executed validation and remaining work

This is a working local JXPI 0.1.0 implementation, with explicitly bounded analysis.
It does not claim complete production language coverage or a completed user-level
installation in these sessions.

Validation covers two executed sessions: the original Windows session below and
a Linux session on 2026-12-18 at commit
`bd55dcfa693126d133dbccd5b262dff8b2e16a86`, including a permissions fix made
during that Linux work, a separate scratch Tree-sitter runtime check the
same day, and follow-up extraction fixes executed on Linux on 2026-12-19
(run-005) and 2026-12-21 (run-006, base `dcfd98b`; run-007, base `279f44a`)
(see "Linux validation").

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
  (`exports.f = () => {}`) remained unmapped at run-006;
  the contained assignment form is addressed by the
  run-007 change below. The object-literal form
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

### Python crash fix, qualification, specifier gate, CommonJS and Watchdog verification (2026-12-21, run-007)

The bounded limitations listed at the end of the run-006
section above that are fixable locally (G1–G6) are
addressed in the accompanying change, and the Watchdog
live `Observer` path is verified (V1). Base is merged
`main` at `279f44a` (PR #2). The parser revision is
bumped to `jxpi-4`, so the first rescan of an existing
index reparses every file once and picks up the new
symbols; a rescan-invalidation test proves the
stale-revision path. Regression tests assert the
Tree-sitter path directly (`tree_sitter_parse()`,
confidence 0.75) and skip cleanly when the pack is
absent, except where an error-tree sample is noted.

- **Python same-line crash fixed (G1).** The duplicate
  collapse (`_collapse_duplicate_symbols`, first-wins on
  `(qualified_name, start_line)`) now also runs at
  `parse()` exit, after the `except` block, so every
  path (Python AST, Tree-sitter, heuristic, partial
  symbols from a failed parse) guarantees the schema
  `UNIQUE(file_id, qualified_name, start_line)`
  invariant; the Tree-sitter-internal call is kept, so
  prototype definition preference is still resolved
  before either collapse. Same-line repeated uppercase
  constants (`FOO = 1; FOO = 2`, `FOO = FOO = 1`,
  class-body `C.LIMIT`) emit once and scan clean
  (`errors == 0` at `Indexer.scan` level). The Python
  visitor also gains `visit_AnnAssign` (uppercase
  annotated constants, including bare `FOO: int`) and
  tuple/list/starred target unpacking (`BAR, BAZ = 1, 2`,
  nested and starred forms), uppercase names only.
  Defense in depth: the scan loop wraps each changed
  file's `_store` in a per-file `SAVEPOINT` — a storage
  `sqlite3.IntegrityError` (that exception only) rolls
  back to the savepoint, keeps the last-good row
  (`seen_job` touch, cache key unadvanced so the next
  scan retries), increments `errors`, and records one
  `index_errors` row while remaining files continue;
  `changed`/`created_hashes` accounting is success-only,
  and an explicit `BEGIN` keeps the savepoint always
  nested so batch atomicity is preserved. The watcher
  catch tuple adds `sqlite3.Error`, so a live watch
  survives storage faults (counted in `failures` and
  logged, never silent), and its first loop always
  reconciles regardless of host uptime.
- **Rust `mod` qualification and associated items (G2).**
  `mod_item` extracts as kind `module` and parents its
  subtree: inline mods qualify children (`inner.go`,
  `inner.S`), nested mods compose (`a.b.f`), file mods
  (`mod outer;`) and empty mods emit the module symbol,
  impls in mods compose (`m.S.go`), and free functions
  in mods stay `function`. Associated types and
  constants emit only under a strict trait/impl gate
  (`associated_type`/`type_item` as `type`, `const_item`
  as `constant`: `Tr.Item`, `Tr.N`, `S.X`, `S.Y`,
  trait-impl items qualified by self type). Top-level,
  mod-level, and fn-local `const`/`type`/`static` items
  stay unemitted (see Known limitations).
- **Go receiver qualification (G3).** Methods qualify
  by receiver base type (`S.Run`, `S.Stop`): pointer
  receivers unwrap, generic receivers strip type
  arguments (`S[T]` → `S.Run`, `*Pair[K, V]` →
  `Pair.PtrPair`), unnamed receivers work, and
  qualified receivers drop the package (`pkg.S` →
  `S.Qual`, invalid Go, best-effort). Unresolvable
  receivers fail closed to the bare method name. Kind
  stays `method`; the emitted method parents its body
  subtree.
- **TypeScript parameter properties and class fields
  (G4).** Plain JS/TS class fields, constructor
  parameter properties, and interface property
  signatures emit under the new kind `field`
  (`C.name`, `C.id`, `C.#priv` verbatim, `I.a`).
  Parameter properties require an accessibility
  modifier or `readonly`, an identifier pattern, and an
  enclosing constructor; multiline constructors place
  the field on the parameter's line. `declare`,
  `abstract`, and type-only fields emit as fields, as
  do function-typed interface signatures (`I.f` as
  `field`, not `method`); interface signatures are
  gated to `interface_body` parents, so `object_type`
  members emit nothing. Function-valued fields keep
  kind `method` with exactly one emission per field
  node. String-named and computed names, index
  signatures, and destructured/rest parameter patterns
  emit nothing.
- **Specifier use-site gate and forward/definition
  dedup (G5).** The body-or-forward gate now covers all
  four specifiers (`class`/`struct`/`enum`/`union`)
  with a missing-declarator filter: definitions emit
  from any parent, standalone forwards emit, and
  elaborated use sites (declarator-bearing declarations,
  parameters, return types, field types, template
  arguments, `new`, typedefs) emit no duplicate — so
  `struct S { … }; struct S other;` and
  `void f(struct S* s)` each yield `S` once. The filter
  also fixes linkage forwards: `extern "C" enum E;`,
  `union U;`, and `class C;` now emit (that sample
  parses at confidence 0.4 under the pinned grammar;
  triples are asserted without a confidence claim).
  Forward-vs-definition dedup groups specifiers by
  `(qualified_name, kind)`: a body definition drops
  forwards, two body definitions both survive
  fail-safe, and a forwards-only group keeps the first
  forward. Qualified specifier names normalise
  (`class Outer::Inner { … };` → `Outer.Inner`, name
  `Inner`), including in the scope pre-scan.
- **Contained CommonJS assignment exports (G6).**
  Top-level assignments (a `program`-child
  `expression_statement` only) rooted at `exports` or
  `module.exports` with identifier properties and a
  function-valued right-hand side extract as functions:
  `exports.login = …` → `login`,
  `module.exports.run = …` → `run`, and the default
  export `module.exports = function() {}` →
  `("exports", "module.exports", "function")`. Nested
  bindings in the export body qualify under it
  (`login.inner`). Deep chains, subscript/computed
  left-hand sides, nested-scope, chained, and sequence
  assignments, non-function and class right-hand sides,
  and bare `exports = …` emit no CommonJS symbol (class
  and object right-hand sides keep their existing
  single emission). The gate is limited to the
  JavaScript/TypeScript/TSX language strings.
- **Watchdog live `Observer` verified (V1).**
  `test_watcher_live_observer_create_modify_delete`
  runs `watch()` with the real Observer
  (`reconciliation_seconds = 3600`, debounce 0.25 s)
  and asserts create, modify, and delete are each
  reflected in the index after debounce, with
  `backend == "watchdog"`, `failures == 0`, and clean
  shutdown. It passes on the base and after the change
  (verify-only; no defect conversion was needed) and
  passed three consecutive QA runs without flake.
  Watchdog live delivery therefore moves from
  still-untested to tested (see "Still untested" and
  Acceptance status); the polling/reconciliation test
  still passes.
- **Security return-loop hardening.** Independent
  security review required two return loops (below).
  Qualified-name composition is now capped at the
  innermost 64 ancestor segments plus the leaf and
  1024 characters (leaf never dropped; a single
  over-long segment truncates), applied in the
  Tree-sitter walk, prototype and namespace/impl
  prefixes, the scope pre-scan, and the Python visitor,
  so deep nesting is linear instead of quadratic
  (50,000 nested Rust mods parse in about 1.7 s with
  bounded name bytes, where the uncapped composition
  was OOM-killed). `SECRET_PATTERNS[3]` drops its
  unbounded prefix run and makes the suffix run
  possessive; output equivalence with the old pattern
  was proven independently (an 88,021-case corpus with
  zero `redact()` mismatches, plus targeted and fuzz
  comparisons in review). Per-node parent walks in the
  Rust, CommonJS, and field gates were replaced with
  stack-carried parent types, removing the remaining
  depth quadratics; no `node.parent` code sites remain
  in `parsers.py`.
- Suite after the fixes: **188 passed** with parsers
  installed; **51 passed, 137 skipped** without. Base
  `279f44a`: 145 passed / 39 passed + 106 skipped. The
  delta is 43 tests (32 from the tests-first phase —
  28 regressions plus 4 automation, with 9 flipped in
  place — 7 from security return loop 1, and 4 from
  return loop 2): with parsers 145 + 43 = 188; without,
  12 of the new tests pass and 31 skip (51 passed,
  106 + 31 = 137 skipped). Ruff check and format
  clean; test-gap covered=3, gap=0. Fail-before: the
  tests-first set fails **36** on `279f44a` with
  parsers (9 flipped + 24 new regressions + 3
  resilience; the scan-level test fails with the
  original `IntegrityError`), re-verified identically
  in a pristine scratch copy; remediation tests are
  likewise fail-before verified (batch-atomicity with
  the `BEGIN` nesting removed, deep-nesting timing
  bounds with parent walks restored, first-loop
  reconciliation with the old `last_full` restored).
  Guards that pass on the base by design are named in
  the run evidence (associated-gate exclusions,
  unresolvable-receiver fail-closed, CommonJS
  exclusions and no-double-emission, and the
  Tree-sitter leg of the collapse invariant).
- Independent verdicts: QA **PASS** (full suite both
  configurations, fail-before re-check, probe table,
  symbol-loss diff, V1 run three times, adversarial
  probes; no defects); security **PASS after 2 return
  loops** (initial FAIL on SEC-2 qualified-name
  composition quadratic/OOM, SEC-3 gate parent walks,
  and SEC-1 savepoint batch atomicity; re-audit FAIL
  on SEC-4 CommonJS and SEC-5 field parent-walk
  quadratics plus OBS-5 first-loop reconciliation;
  final re-audit PASS with SEC-1..5 and OBS-5 closed);
  code review **APPROVE** (no blocking findings; the
  interface-body gate, the `SECRET_PATTERNS` change,
  one corrected test line assertion, and applying the
  composition cap in the Python visitor and scope
  pre-scan were each judged justified; minors M1/M2
  are recorded under Known limitations). Broken-syntax
  degradation (confidence 0.4) is unchanged.
- Probe and symbol-loss: probes via `parse()` /
  `tree_sitter_parse()` directly match the expected
  symbols for every fix. The heuristic-vs-Tree-sitter
  loss diff is `lost=[]` except the whitelisted bogus
  heuristic enum named `class`, whose removal is the
  fix itself. Self-indexing JXPI itself yields an
  identical symbol set before and after (433 symbols,
  48 files; no additions or removals), confirming no
  Python-path regression on this corpus; the
  AnnAssign/tuple additions are proven by probes and
  regression tests where those constructions occur.
- benchmark (250 files): no regression beyond noise. The
  measurement session shared the VM with an unrelated
  CPU-saturating process, so wall-clock values are inflated
  for base and new code identically; the verdict rests on
  same-session CPU-time A/B (initial-scan CPU +0.6–2.7%,
  unchanged/one-file CPU new ≤ base, search CPU equal) and
  the cleanest run's medians (keyword 8.805 ms, semantic
  9.737 ms, hybrid 11.994 ms — bracketing run-002/run-006).
  DB size identical (1,245,184 B), RSS unchanged. Synthetic
  workload, shared VM — not a monorepo claim.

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
- Windows-only behavior (PowerShell installer, permanent-install WinError 5,
  `.venv/Scripts/jxpi.exe`) was not reproduced on Linux, by design.
- Large-monorepo performance: the benchmark is a bounded synthetic workload.

### Known limitations from the Linux work

- Tree-sitter extraction is syntax-level (`status="partial"`).
  After run-007 (2026-12-21) the remaining bounded limitations
  are:
  - A namespace free function whose namespace is declared only
    in a header (not in the parsed file) may stay classified
    `method` under the unknown-scope fallback; its qualified
    name is still correct. Namespaces declared in-file
    classify correctly. Fixing this needs cross-file
    namespace knowledge and stays report-only.
  - Deduplication is per parsed file: cross-file
    declaration/definition pairs (prototype, specifier
    forward/definition, Rust file-module children in other
    files) both survive as symbols. Both locations are
    legitimate; consumers can group by qualified name.
  - Same-line overloads collapse to the first symbol: the
    schema `UNIQUE(file_id, qualified_name, start_line)`
    cannot store two same-line symbols with one qualified
    name, so the parser keeps the first in document order
    (definition preference applied first). Overloads on
    distinct lines are all stored. A proper fix needs a
    schema v3 migration (a design note exists: add
    `symbols.start_column`, backfill 0, and re-key UNIQUE
    to `(file_id, qualified_name, start_line,
    start_column)`; `symbol_locations.column_number`
    already exists but is never populated) under the
    destructive-migration gate.
  - Qualified-name composition is capped at the innermost
    64 ancestor segments plus the leaf and 1024
    characters. Beyond the cap, outermost scope segments
    are dropped (the leaf is always kept, truncated only
    if it alone exceeds 1024 characters), so a child's
    capped name may no longer carry its parent symbol's
    qualified name as a prefix, and distinct deep branches
    sharing their innermost 64 segments share capped
    names (same-line pairs collapse to one; different-line
    pairs are both stored under the same capped name).
    Parent-prefix linkage for graph/DEFINES consumers is
    therefore best-effort beyond the cap; names with at
    most 64 ancestors are exact (review finding M2).
  - An object-literal method named `constructor` with a
    modifier parameter emits a bare `field` on invalid
    TypeScript (`const o = { constructor(private x: number)
    {} }` yields field `x`): the parameter-property gate
    matches the `method_definition` name without requiring
    class ancestry. Parameter properties in anonymous
    class expressions likewise emit bare field names.
    Valid class constructors are unaffected (review
    finding M1).
  - CommonJS extraction is contained to top-level
    `exports.<prop>`, `module.exports.<prop>`, and
    `module.exports = <function>` with function values.
    Root matching is lexical, so top-level shadow bindings
    (`const exports = {}; exports.x = () => {}`) emit
    false-positive export symbols. Deep chains
    (`exports.x.y`), subscript/computed left-hand sides,
    alias roots, nested-scope assignments,
    `Object.assign(exports, …)` as a binding, and
    destructuring re-exports stay unemitted.
  - Rust associated types/constants emit only inside
    trait/impl bodies (strict gate): top-level, mod-level,
    and fn-local `const`/`type` items and all
    `static_item`s stay unemitted.
  - C++ friend class forwards (`friend class F;`) emit no
    symbol: the grammar produces no specifier node for
    them (pre-existing grammar gap), so the gate never
    sees them.
  - Body-scale secret redaction remains quadratic on
    keyword-dense text (pre-existing, OBS-6): `redact()`
    over whole files is dominated by the untouched
    unquoted-secret pattern on long contiguous keyword
    runs. Qualified-name inputs to redaction are capped
    at 1024 characters and fast after the run-007
    possessive fix, and the base behaviour is strictly
    worse; run-007 does not extend this surface. A
    follow-up should bound the remaining patterns with
    equivalence tests.
  - String-named and computed JS/TS field and signature
    names, interface index signatures, object-literal
    non-function `pair` values, and destructured/rest
    parameter-property patterns extract no symbol.
  - Two body definitions of one specifier name in a file
    are both kept fail-safe (primary template versus
    explicit specialisation share the stripped name
    `Box`); specifier dedup never merges two bodies.
  - Go qualified receivers drop the package
    (`pkg.S[T]` → `S.Run`): methods cannot be defined on
    foreign-package types in valid Go, so this is
    best-effort on invalid code. Unresolvable receivers
    stay bare methods.
  - The Python constant model stays bounded: attribute
    constants (`self.FOO`), lowercase annotated variables,
    and annotated `__all__` exports extract no symbol.
    The per-file scan guard covers `IntegrityError`
    only by design; other storage faults abort CLI scans
    visibly (the watcher survives them via its broader
    `sqlite3.Error` catch), and the guard's
    `index_errors` text is schema-only identifiers
    inserted without a redaction pass (verified to carry
    no source text).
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
  - Pathological nesting degrades per symbol, never
    file-wide, and stays linear: declarator/scope bounds
    (32), the namespace/class classification sets
    (prefixes capped at depth 64 — beyond it,
    qualified-scope classification falls back to `method`
    while direct definitions are unaffected), the
    qualified-name composition cap above, Ruby scope
    segments (iterative, capped at 4096), stack-carried
    gate checks with no per-node parent walks, and a
    `MemoryError` handler that degrades the file to
    heuristic extraction instead of escaping. The worst
    measured crafted cases on the validation VM (50,000
    nested Rust mods; 20,000 nested C++ structs) parse in
    about 1–2 s with name bytes bounded by
    symbols × 1024.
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
  - Pretrained neural embeddings remain unverified: only
    the local LSA backend is tested, and verifying a
    neural model needs an approved model download (no
    download code exists). Windows/macOS behaviour,
    including the Watchdog backends there, remains
    unverified for lack of a host (see "Still untested").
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
| Python AST, declarations, static relationships | Yes — including uppercase annotated (`AnnAssign`) and tuple/list constants and the `parse()`-exit same-line duplicate collapse after run-007 | Dynamic behavior and full type resolution remain incomplete; attribute/lowercase annotated constants stay outside the constant model |
| Requested language classification | Yes | Rich language coverage requires more tested adapters |
| Tree-sitter | Partial — runtime tested on Linux (tree-sitter 0.25.2, language-pack 0.13.0; 10-language probe plus F1–F9 and G1–G6 samples via `tree_sitter_parse()` directly, see "Tree-sitter runtime check" and the run-006/run-007 sections); C/C++ declarator names, prototypes, operators including conversion operators, gated specifiers with forward/definition dedup, namespace-qualified classification, template stripping, Ruby classes/modules/singletons, JS/TS arrow/function/generator bindings, TS parameter properties and class/interface fields (kind `field`), contained CommonJS assignment exports, Rust impl/trait methods, `mod` qualification and associated types/constants, and Go receiver-qualified methods extract after the 2026-12-19 and 2026-12-21 fixes (parser revision `jxpi-4`; **188 passed** with parsers) | Bounded syntax-level extraction (see "Known limitations"): header-only namespace functions may stay `method`, cross-file decl/def duplicates remain, same-line overloads collapse to first (DB UNIQUE limit; schema v3 design note exists), qualified-name composition capped at 64 ancestors / 1024 chars with parent-prefix linkage best-effort beyond the cap, CommonJS beyond the contained shapes unmapped with shadowed-root false positives, Rust top-level `const`/`type`/`static` unemitted, friend forwards unemitted (grammar gap), string/computed field names unmapped; not runtime tested on Windows |
| API/database extraction | Tested supported declarations | Comprehensive schemas, middleware, migrations and ORM relations remain partial |
| Architecture reports with evidence | Yes, all 20 topics | Unknowns remain where evidence is insufficient |
| Full-text and real semantic/hybrid search | Yes, LSA | Pretrained neural model not installed or tested |
| Investigation and decision memory | Yes | Test verification is the saving agent's recorded assertion |
| Incremental updates, recovery, polling, freshness | Yes — polling/reconciliation and Watchdog live `Observer` delivery both tested on Linux (`test_watcher_live_observer_create_modify_delete`: create/modify/delete reflected through debounce with `backend == "watchdog"`; per-file storage-failure guard and watcher `sqlite3.Error` survival tested) | Syntax-tree edit reuse not implemented; Watchdog backends on Windows/macOS unexercised |
| Git metadata | Branch and dirty-source tests | Commit hash reading implemented; no user repository commits created |
| MCP | All 39 tools exercised over stdio on Windows; 39 listed with a subset exercised on Linux | Data payloads use a validated JSON envelope rather than a distinct typed model for every result row |
| Skill and global instruction policy | Bundle and isolated install verified | Live user installation blocked; Codex restart required afterward |
| Security check and SQLite integrity | Passed on actual validation data | Pattern-based secret detection and process-tree listener audit have stated limits |
| Backups/restoration | Yes | Filesystem protection; no application-level encryption |
| Unix compatibility | Linux: Yes — executed (see "Linux validation"); empty/relative `XDG_DATA_HOME` ignored per the XDG spec after the 2026-12-19 fix; relative `JXPI_HOME` absolutized in `default_home()` (`expanduser().absolute()`) after the 2026-12-21 run-006 fix; home-path handling unchanged in run-007 | macOS/BSD not exercised; Windows modes unchanged by the POSIX fix; directory/database permissions (0700/0600) verified on Linux after the fix above; storage validation still rejects in-repository and symlinked destinations |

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
