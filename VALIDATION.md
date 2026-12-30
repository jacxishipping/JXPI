# Executed validation and remaining work

This is a working local JXPI 0.1.0 implementation, with explicitly bounded analysis.
It does not claim complete production language coverage or a completed user-level
installation in these sessions.

Validation covers two executed sessions: the original Windows session below and
a Linux session on 2026-12-18 at commit
`bd55dcfa693126d133dbccd5b262dff8b2e16a86`, including a permissions fix made
during that Linux work, a separate scratch Tree-sitter runtime check the
same day, and follow-up extraction fixes executed on Linux on 2026-12-19
(run-005) and 2026-12-21 (run-006, base `dcfd98b`; run-007, base `279f44a`;
run-008, base `656b3d1`, executed 2026-12-21 to 2026-12-23 including the
run-010 incremental-resolution extension; run-009, base `29d7701`,
executed 2026-12-24, schema v3)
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

### Redaction bound, extraction residuals, cross-file classification and monorepo scale (2026-12-21 to 2026-12-23, run-008 + run-010 extension)

The bounded limitations listed at the end of the run-007
section above that are fixable locally (H1–H12) are
addressed in the accompanying change, together with
cross-file namespace/class classification (D1-B), `.h`
content sniffing, query-layer decl/def grouping (D1-A),
synthetic monorepo scale verification at 50k files (V1),
and — after the one-file rescan budget failed as written —
incremental graph resolution (the run-010 extension,
executed inside this unlanded tree) plus two additive
kind indexes. Base is merged `main` at `656b3d1` (PR #3).
The parser revision is bumped to `jxpi-5`, so the first
rescan of an existing index reparses every file once;
C/C++ files additionally carry a `;scopes-<hash>` revision
suffix so a changed repo-level scope set reparses exactly
the C/C++ subset. Schema stays v2: the two indexes
(`graph_kind` on
`architecture_relationships(repository_id, kind, file_id)`,
`docs_repo_kind` on
`knowledge_documents(repository_id, kind)`) are additive,
created idempotently by `migrate()` with no version bump
(first open after upgrade needs write access; the one-time
build is ~58 s at 50k files and concurrent openers wait
with a bounded retry instead of failing). D2 (name-cap
prefix linkage beyond 64 ancestors) is accepted as a bound
with no code; D3 (Python attribute constants, `self.FOO`)
is deferred with no code in this run. The gated items'
status is unchanged: schema v3 (same-line overloads),
neural embeddings, and Windows/macOS verification were
not executed.

- **Body-scale redaction bounded (H1, OBS-6 closed).**
  The unquoted-secret regex and the quoted pattern
  (`SECRET_PATTERNS[3]`) are replaced in `redact()` by
  line-based manual matchers that reuse every existing
  guard unchanged; the regexes remain only as a frozen
  equivalence reference and are never applied to
  untrusted-length text (see Known limitations for the
  retained-pattern caveat). The 64 KB contiguous keyword
  run that took 18.1 s on `656b3d1` now redacts in
  ~3 ms; 256 KB in ~12 ms (linear). Equivalence against
  the base implementation: 46,734 committed fuzz cases
  with 0 mismatches, plus independent QA (30,000 cases)
  and security (60,000 cases) fuzzing, all 0 mismatches.
- **JS/TS residuals (H2/H3/H6/H7).** CommonJS export
  roots shadowed by a top-level binding (`const exports`,
  `let module`, import/function/class shadows, including
  destructuring and `var`/assignment forms) emit nothing
  for that root, file-wide and order-independent; legit
  unbound roots are unchanged. Parameter-property fields
  require class ancestry: object-literal `constructor`
  methods emit no bare field, and anonymous class
  expressions qualify fields by their direct binding name
  or suppress them. String-named and literal-computed
  class/interface fields extract with the same name text
  as the method path (`C.'str-name'`); non-literal
  computed names and index signatures still extract
  nothing (no static name exists). A `function_declaration`
  inside a class static block is kind `function`
  (`C.sf`), matching arrow bindings in the same block.
- **Rust and Ruby residuals (H4/H8).** Top-level and
  mod-level `const`/`static` emit as `constant` and
  `type` as `type`, scope-qualified (`MAX`, `m.INNER`,
  `S`); fn-local items stay unemitted. Ruby
  `singleton_class` pushes an owner scope from its value:
  `class << obj` yields `obj.via_obj`, `class << self`
  is unchanged, constant/scope-resolution values compose.
- **C++ residuals (H5/H9/H10/H11).** `friend class F;`
  forwards emit a forward `class` symbol that dedups
  against an in-file definition. Array parameters
  normalise to their adjusted pointer form in the
  prototype dedup key (single- and multi-dimensional,
  qualifiers preserved), so array/pointer proto-def
  pairs dedup to one; dedup stays fail-safe where
  spellings differ beyond the rules. The dedup key folds
  enclosing template-specialisation arguments, so the
  primary `Box.get` and both specialisation members
  (`Box<int>`, `Box<double>`) survive as distinct
  locations. The doubled-head declarator
  `S ::S::make()` extracts as `S.make` (repeated-path
  rule); constructors and forms with a real return type
  are untouched.
- **Python `__all__` (H12).** Module-scope `__all__`
  (assignment and annotated) emits as a `constant`.
  Other dunders, attribute constants (`self.FOO`, D3),
  and lowercase annotated variables stay outside the
  constant model.
- **Cross-file classification (D1-B) and `.h` sniff.**
  Pass 1 collects namespace/class scope paths repo-wide
  (sidecar `scope-cache.json` in the 0700 storage root,
  keyed by content hash + parser revision); pass 2 parses
  C/C++ files against the union, so a header-declared
  namespace free function defined in a `.cpp` classifies
  `function` and class members classify `method` in both
  files. Decl/def duplicates both survive as legitimate
  locations (D1-A grouping below). Bounds, all labelled
  in job details when they trip: 5,000 scope paths per
  file, stored paths capped at 1024 chars, 200,000-entry
  and 48 MiB union caps with fallback to per-file scopes,
  48 MiB cumulative retained-entry bound (retention
  dropped and re-collected next scan; classification
  stays exact via the in-memory union), 64 MiB sidecar
  bound on load and write (oversize is a cache miss,
  never a crash; deeply nested sidecar JSON likewise).
  `.h` files are content-sniffed (C++ markers → `cpp`,
  else `c`, with a grammar-error fallback rule over a
  256 KB cap) instead of always routing to C.
- **Grouped symbol locations (D1-A).** MCP
  `search_symbols`/`get_symbol` group by
  `(repository_id, qualified_name)` with locations never
  merged; `get_class` and CLI `symbol` stay flat (the
  asymmetry is documented in the tool descriptions).
  Locations are capped at 50 per group and 500 per page,
  labelled per entry (`locations_total`,
  `locations_returned`, `locations_truncated`); every
  group keeps at least one location, `kinds` describes
  the whole (kind-filtered) group including truncated
  locations, and freshness reads cover retained
  locations only. The caps bound response size and
  freshness work, not the underlying group scan.
- **Incremental graph resolution (run-010 extension).**
  A one-file change no longer rebuilds the whole
  relationship graph: the affected neighbourhood (seed
  files plus importers whose candidate union intersects
  the seed) is rebuilt, with exactness guards (stray
  IMPLEMENTS rows, majority-of-rows/files thresholds,
  computation/incremental failure, and the crash guard
  all fall back to a full rebuild in the same
  transaction). Proven by a 2,000-step mutation fuzz
  against from-scratch rebuilds with zero mismatches
  (relationships/symbols/files/directories/languages/
  grouped hashes compared after every mutation; every
  step resolved incrementally, so full-fallback
  equivalence rests on the named fallback tests) and by
  baseline hashes identical across the extension and
  both security return loops (124/124 sha256 fields).
  Relationship sets are identical to full resolve;
  presentation order can churn in importer-heavy states
  (Architecture top-40 was 40/40 against same-DB full
  resolve; traverse truncation swaps only on high-degree
  unresolved nodes) — accepted explicitly for this run.
  The directories table is rebuilt only when the path
  set can have shrunk or after a crash/initial scan
  (see Known limitations for the external-corruption
  caveat and its force-scan repair).
- **Scale verification (V1, synthetic).** Deterministic
  mixed-language corpora (seed 20261221) at 2k/10k/50k
  files on this VM class (1.5 shared CPUs, slow virtual
  disk, workers = 1 under the quota cap). Final 50k
  numbers: initial scan 421.8 s, per-file median
  **4.371 ms** (bar ≤5 ms, as written), fitted exponent
  **1.028**, unchanged rescan ratio **0.338**, one-file
  rescan median **1.4325×** unchanged over 3 warm pairs
  (bar ≤1.5×, as written; pairs 1.4812/1.4325/1.3295),
  keyword/FTS warm p95 **88.2 ms**, LSA warm p95
  **383.3 ms**, peak RSS **304.9 MiB**, 0 scan errors,
  50,000/50,000 spot symbols, decl/def kind agreement.
  Two criteria were changed during the run and are
  reported as changed, never as the original bar: the
  rescan budget was re-ratified 40% → 60% in the design
  phase on calibration evidence (the final 0.338 passes
  the original 40% as well), and the FTS budget is
  measured as the median of 3 rounds' p95 in warm
  conditions (protocol fixed before the loop-2
  measurement; cold first-execution values are recorded
  separately in the run evidence and are much higher —
  first-touch page faults). The one-file and per-file
  budgets pass as originally written, after two return
  loops, the run-010 extension, an authorized index
  amendment, and a final remediation loop; the full
  failure history (per-file 9.20 ms, FTS 182.4 ms,
  one-file warm 1.64× → 1.774× → 1.5424× → 1.4325×,
  including an index-induced FTS planner regression to
  191.6 ms fixed by pinning the filter-join order with
  `CROSS JOIN` while keeping the index) is in the run
  evidence. Synthetic corpus caveat: uniform small
  files, corpus-sized FTS match sets, and an affected
  set of 1 for the one-file protocol (the corpus has no
  imports/inheritance), so these are observed scaling
  behaviours on this VM class, not a universal
  monorepo guarantee.
- **Suite counts.** Base `656b3d1`: 188 passed with
  parsers; 51 passed + 137 skipped without. The last
  full-suite run on this tree (after the e11
  remediation) is **441 passed** with parsers and
  **193 passed + 248 skipped** without. Two security/
  review return loops since then added 24 + 11 tests
  (targeted runs green in both configurations; baseline
  hashes unchanged), so the expected final counts are
  **476 passed** with parsers and **214 passed + 262
  skipped** without — collection on the final tree
  confirms 476 tests, and the full-suite re-run that
  confirms the pass/skip split is the run's final
  verification step, not yet executed at the time of
  writing. Fail-before: the tests-first set failed
  **74** on `656b3d1` with 61 guards passing by design;
  re-checked independently on the grown file, **97
  failed / 61 passed** (the 23 later tests all
  fail-before, guards still exactly 61; 17 pass-on-base
  tests are guards in substance but unmarked in name).
  Symbol-loss diff on the JXPI tree itself:
  `lost=[]`, `gained=[]` (822 symbols, pristine vs
  current code); H7/H8/H11 intended kind/owner/name
  corrections do not occur in this Python-only tree and
  are pinned by regression tests. Ruff check and format
  clean.
- **Independent verdicts.** QA **PASS** (no blocking or
  medium defects; four low items — guard naming,
  directories external-corruption caveat, index-ensure
  name-only check, H1 timing-guard level — the middle
  two fixed or documented in the return loops below).
  Security **FAIL, then PASS after two return loops**:
  initial FAIL on grouped locations unbounded, per-parse
  scope-union copy O(files × union), and scope-path
  length amplification with an unbounded sidecar
  (all Medium, all fixed with bound-asserting tests,
  plus foreign-DB refusal, index-definition validation,
  and DB mode re-tightening); re-audit FAIL narrowly on
  cumulative scope-entry bytes across files and a
  nested-sidecar crash (fixed with 48 MiB accounting,
  bounded in-flight window, pre-serialization size
  estimate, and cache-miss handling); final re-audit
  **PASS**, with the sidecar load-parse peak assessed
  Low/non-blocking (see Known limitations). Code review
  **CHANGES-REQUIRED, then APPROVE** after the same
  first return loop (union copy, grouped fetch/caps,
  truncation limitation persisting across cache hits).
  Redact equivalence was audited explicitly by both QA
  and Security (above). Broken-syntax degradation
  (confidence 0.4) is unchanged.
- **Benchmark (250 files).** No regression beyond noise
  vs base `656b3d1` in interleaved same-session pairs:
  current faster on initial (0.746/0.685 s vs
  0.867/0.837 s), unchanged (0.408/0.476 s vs
  0.644/0.633 s), and one-file (0.352/0.365 s vs
  0.513/0.546 s) scans; search medians bracket the base
  (keyword ~7.9–8.1 ms, semantic ~9.7–9.8 ms, hybrid
  ~11.5–11.7 ms); RSS ~53 MiB both; database
  +36,864 B for the two kind indexes. Shared-VM
  wall-clock contention caveat kept, as in run-007.

### Schema v3 same-line overloads (2026-12-24, run-009)

Same-line overloads and same-line redefinitions are no
longer silently collapsed to the first symbol. Base is
merged `main` at `29d7701` (PR #4). The symbols
uniqueness key moves from
`UNIQUE(file_id, qualified_name, start_line)` to
`UNIQUE(file_id, qualified_name, start_line,
start_column)` (Option A, approved by MINJESCU
2026-12-21 under the destructive-migration gate);
`SCHEMA_VERSION` is 3 and the parser revision is bumped
to `jxpi-6`, so the first scan after migration reparses
every file once and recovers overloads the v2 key had
dropped. Neural embeddings and Windows/macOS
verification remain gated and unexecuted.

- **Column emission.** All 8 symbol emission sites state
  a column explicitly (`symbol()` requires the
  `start_column` keyword, so a future site cannot
  silently default to 0): Python definitions,
  `__all__`, constants (per-`Name` `col_offset`, so
  tuple/chained same-line targets stay distinct), and
  annotated assignments; C++ prototypes take the
  *declarator* start (line and column — one declaration
  node can carry several declarators,
  `void h(int), h(double);`, which share the node start
  but not the declarator start), friend forwards and
  generic Tree-sitter declarations take the node start,
  and the heuristic parser takes the keyword character
  offset within the line. Column semantics are
  parser-native (Tree-sitter/Python byte offsets,
  heuristic character offset); one file has exactly one
  parser, so the key only needs within-file
  distinctness. The parser-side collapse guard keeps
  first-wins on `(qualified_name, start_line,
  start_column)`, so same-node duplicate emissions
  (field+pair bindings, reopened modules) still cannot
  crash a scan. `symbol_locations.column_number` is now
  populated from the same value (it was always 0);
  grouped symbol locations carry `start_column`, and
  the span lookup tie-breaks by it, so same-line
  overloads are distinguishable and resolve
  deterministically to the first declaration.
- **Migration (v2 → v3, also v1 → v3 chained).** Fresh
  databases are born at v3 with no rebuild and no
  backup. An existing v1/v2 database is rebuilt on
  first open: shape validation first (fail-closed,
  byte-identical, before any backup — unknown/missing
  `symbols` columns, unknown indexes or triggers on
  `symbols`, a non-`INTEGER NOT NULL` `start_column`,
  or a v3 claimant whose unique key is not exactly the
  4-part key are all refused untouched for manual
  repair rather than silently dropped or accepted),
  then an automatic timestamped pre-migration backup,
  then one `BEGIN IMMEDIATE` transaction that
  re-validates the shape and version inside the
  transaction (closing the backup window: a version
  bump to a future schema, an extra column, a trigger,
  or an FK orphan appearing during the backup all roll
  back to the intact old database with the backup
  named in the error), copies `symbols` with ids
  preserved verbatim (FK children in
  `symbol_locations`, `interfaces`, and `tests` keep
  pointing at the same ids; legacy rows backfill
  `start_column=0`), asserts the row count, and runs
  `integrity_check` plus `foreign_key_check` *before*
  commit, so a failed gate leaves the intact v2
  database, never a committed-but-dirty v3. A crash or
  kill mid-rebuild likewise leaves intact v2 plus the
  backup (exercised with SIGKILL on a 1,000,000-symbol
  corpus). Concurrent openers are safe: one migrates,
  the others proceed on the migrated database;
  duplicate backups from concurrent openers are
  harmless 0600 snapshots, and a backup may predate
  intervening v2 writes that the rebuild then reads
  in-transaction. A locked database fails closed
  naming the backup; the caller retries.
- **Rollback and restore.** There is no in-place
  downgrade, and v2 code refuses a v3 database
  (`Database is newer than this JXPI version`).
  Rollback is restoring the automatic pre-migration
  backup: v3 code accepts it and re-migrates; v2 code
  restores it as the downgrade path. `restore()` now
  accepts versions {1, 2, 3} and validates the backup
  (core tables, `symbols` shape, foreign keys) *before*
  overwriting the current database, so a foreign or
  FK-orphan backup is refused with the current
  database untouched. Existing v2 backups are untouched
  by migration and remain restorable. Post-migration
  scans only add rows the v2 key would have dropped,
  so a rollback loses nothing beyond re-indexing.
  Overloads already lost under v2 are not resurrected
  by the migration itself; they recover on the first
  `jxpi-6` scan.
- **Suite counts.** Base `29d7701`: 476 passed with
  parsers; 214 passed + 262 skipped without. Final:
  **530 passed** with parsers and **255 passed + 275
  skipped** without (54 new schema-v3 tests; 13 of them
  skip without the Tree-sitter pack, accounting for
  the +13 skips; existing pins updated for
  `SCHEMA_VERSION` 3, revision `jxpi-6`, and same-line
  counts now storing both rows). Fail-before: the
  tests-first set failed **22** on `29d7701` with 4
  named guards passing by design (future-version
  refusal, foreign claimants at v1/v2, and one
  collapse guard); the two return loops' defect subsets
  failed 14/4 and 7/3 on the pre-fix trees. Ruff check
  and format clean.
- **Independent verdicts.** QA **FAIL, then PASS**
  after return loop 1 (post-commit FK/integrity gate
  failed open on reopen; gates moved pre-commit).
  Security **FAIL, then PASS** after the same loop
  (that gate, silent drop of unknown `symbols`
  columns/indexes/triggers, and incomplete v3-claimant
  shape validation — all fixed fail-closed; SIGKILL
  mid-rebuild, refusal byte-identity, locked/concurrent
  and WAL behaviour, and restore isolation all proven
  in the first audit). Code review
  **CHANGES-REQUIRED twice, then APPROVE** (loop 1: the
  same gate plus test gaps; loop 2: the backup-window
  race and a v2/v3 shape asymmetry, both fixed with
  deterministic race tests). Residual lows are listed
  under Known limitations.
- **First-scan and migration cost (t13, populated
  corpus).** Measured on the run-008 synthetic corpora
  (seed 20261221), parsers venv, this VM class.
  Migration rebuild on a populated 10,005-file /
  84,813-symbol / 198 MB v2 database: **2.5–3.4 s CPU**
  (31.8 s and 86.6 s wall in two samples — disk-state
  dominated, backup copy plus rebuild copy), counts and
  ids preserved, integrity ok; database grows ~5.5%
  (wider unique index, no VACUUM). At 2,005 files the
  migration is 0.73 s wall. The first `jxpi-6` scan
  reparses every file and is the expensive step: a
  complete 2,005-file cycle took **51.6 s** (25.7
  ms/file, 3.7× that corpus's 14.1 s initial scan;
  symbols 17,048 → 17,049 as the same-line overload
  fixture recovered), and two partial 10,005-file
  attempts both ran at **~113 ms/file**, extrapolating
  to ~19 minutes at 10k and, at the same rate, ~94
  minutes at 50k — a labelled extrapolation, not a
  measurement, and the 2k→10k growth suggests the true
  50k rate is worse. The cause is pre-existing
  reparse-all behaviour, not schema v3: a changed file
  is delete-then-reinsert across 14 tables, several
  without a `file_id`-leading index, so each delete
  scans a corpus-sized table (superlinear); every
  parser-revision bump pays it. It is a one-time
  upgrade cost; no run-008 V1 budget covers it (V1
  context: 50k initial 421.8 s, unchanged rescan
  142.7 s). Steady state after migration is unchanged
  within noise at 2k (unchanged scan 6.70/6.84 s
  before vs 6.80/6.77 s after; keyword p50 ~27.6 →
  ~29.6 ms; grouped-symbols p50 ~28.9 → ~29.0 ms).
  Adding `file_id` indexes to the delete-path tables
  is the noted future optimisation, needing its own
  tests and audits.

### Python attribute constants (2026-12-28, run-008 D3)

D3 is adopted as recommended in the run-008 scope:
`self.UPPER` assignments inside `__init__` emit kind
`field` qualified `C.FOO`, mirroring TS field semantics.
Base is merged `main` at `7b8b6e6` (PR #5); this change
is a local uncommitted diff awaiting MINJESCU's gate
approval. The parser revision is bumped to `jxpi-7`, so
the first rescan of an existing index reparses every
file once (the one-time cost profile in the run-009
section applies). Schema stays v3.

- **Model.** UPPER is the existing constant model's
  `str.isupper()` test (`FOO1`, `FOO_BAR`, `_FOO`, and
  `__FOO__` qualify; `FOO_bar` and `self.__all__` do
  not). The receiver must be the literal name `self` and
  `__init__`'s first positional parameter must be named
  `self`: `cls.FOO`, `obj.FOO`, `C.FOO`, `self.inner.FOO`,
  renamed receivers, and a stray `self` that is not the
  receiver emit nothing. Only `__init__` directly (an
  `async def __init__` included, syntax-level model):
  other methods, `__new__`, module-level `__init__`
  functions, and nested function bodies inside `__init__`
  emit nothing for the enclosing class, while control
  flow inside `__init__` and a nested class's own
  `__init__` (qualified through the existing scope path,
  e.g. `C.__init__.Inner.FOO`) do emit. Lowercase
  annotated variables stay out (R4).
- **Assignment forms** mirror the Name-constant model:
  chained/multiple targets, tuple/list/nested/starred
  unpacking, and annotated assignment with or without a
  value (bare annotations are declared surface, B2).
  Augmented assignment (`self.FOO += 1`) and `for`
  targets never create a field. Duplicates follow
  schema v3: distinct lines and distinct same-line
  columns are distinct locations, and a class-body
  constant `C.FOO` coexists with the `__init__` field
  `C.FOO` as separate kinds/locations. Qualified names
  take the existing 64-ancestor / 1024-char cap.
- **Verification.** Tests-first: 14 new positive tests
  failed on `7b8b6e6` (attribute constants emitted
  nothing) and 3 guard tests passed before and after.
  Full suite: **547 passed** with parsers,
  **272 passed + 275 skipped** without (run-009 baseline
  530 / 255+275, plus the 17 new D3 tests). Ruff check
  and format clean. Multi-agent healthcheck 8/8.
  Nothing committed, pushed, or PR'd; landing awaits
  MINJESCU's destructive-git gate approval.

### Measured performance on Linux

Same synthetic 250-file workload, different hardware (1.5 CPU / 6 GB VM), so
treat these as observed on this machine, not a monorepo guarantee: initial
scan **0.822 s**; unchanged scan **0.514 s** with zero vectors regenerated;
one-file modification **0.378 s** with one vector regenerated; median
keyword **9.29 ms**, semantic **10.696 ms**, hybrid **13.033 ms**; peak RSS about
**52.7 MiB**; database **1,245,184 bytes**. The lower search latencies
relative to the Windows figures reflect the different machine and workload
conditions, not a platform claim.

After run-008 (2026-12-23, same VM class, interleaved pairs against base
`656b3d1`): 250-file initial scan **0.685–0.746 s**, unchanged
**0.408–0.476 s** with zero vectors regenerated, one-file **0.352–0.365 s**
with one vector regenerated; median keyword **7.9–8.1 ms**, semantic
**9.7–9.8 ms**, hybrid **11.5–11.7 ms**; peak RSS about **53 MiB**;
database **1,282,048 bytes** (+36,864 B for the two kind indexes).
Synthetic 50k-file corpus (seed 20261221, workers = 1): initial scan
**421.8 s**, per-file median **4.371 ms**, unchanged rescan **142.7 s**
(ratio 0.338), one-file rescan median **1.4325×** unchanged over 3 warm
pairs, keyword/FTS warm p95 **88.2 ms** (median of 3 rounds), LSA warm
p95 **383.3 ms**, peak RSS **304.9 MiB**, 0 errors. Wall times on this
VM are disk-state dominated (changed-file store CPU ~2.4 s vs wall
54–67 s at 50k); ratios, exponents, and CPU splits are the portable
findings. Synthetic workloads, shared VM — not a monorepo guarantee.

After run-009 (2026-12-24, schema v3): migration rebuild on a
populated 10,005-file / 198 MB v2 database **2.5–3.4 s CPU**
(wall 31.8/86.6 s, disk-dominated); first `jxpi-6` full-reparse
scan **51.6 s at 2,005 files** (25.7 ms/file) and **~113 ms/file**
in two partial 10,005-file attempts (extrapolated ~19 min at 10k,
~94 min at 50k at the same rate — labelled extrapolation, not
measured; pre-existing delete-then-reinsert cost, superlinear).
Steady-state unchanged scan and search at 2k are within noise of
the v2 base (see run-009 section).

### Still untested

- Pretrained neural embeddings: `sentence_transformers` not installed;
  local LSA only. (Gated item, status unchanged by run-008.)
- Windows/macOS behavior (PowerShell installer, permanent-install
  WinError 5, `.venv/Scripts/jxpi.exe`, Watchdog backends there) was not
  reproduced on Linux, by design. (Gated item, status unchanged.)
- Real large-monorepo performance: run-008 verified a synthetic
  50k-file corpus on this VM class (see above); a real monorepo with
  import-heavy graph structure, larger files, and rarer search terms
  remains unmeasured. Schema v3 migration and first-scan reparse
  were measured on the synthetic 10k-file corpus (run-009, see
  above); the 50k first-scan figure is a labelled extrapolation,
  not a measurement.

### Known limitations from the Linux work

- Tree-sitter extraction is syntax-level (`status="partial"`).
  After run-009 (2026-12-24) the remaining bounded limitations
  are:
  - Cross-file classification is bounded by the D1-B scope
    caps: scope paths longer than 1024 chars are not stored,
    per-file collection caps at 5,000 paths, and past the
    200,000-entry / 48 MiB union caps (or the 48 MiB
    retained-entry bound) classification degrades to
    per-file scopes or re-collection, always labelled in
    job details; own-file scopes still classify. A
    namespace declared only in a file the scan cannot read
    as C/C++ therefore still leaves qualified definitions
    under the unknown-scope fallback (`method`), with the
    qualified name correct. Sidecar scope names are raw
    identifiers, not redacted, inside the 0700 storage
    root (not in DB backups): an identifier-shaped secret
    used as a namespace/class name persists there
    unredacted.
  - The sidecar load still materializes the parsed JSON of
    a ≤64 MiB file before byte accounting, so a crafted
    sidecar's parse peak is only file-bounded (measured
    worst shapes ~24–26× file size, extrapolated ~1.6 GB
    at the cap). Assessed Low: the sidecar is JXPI-written
    state in the 0700 storage root, JXPI-written sidecars
    are retention-accounted ≤48 MiB, and post-parse
    handling fail-softs (retention dropped, labelled,
    classification exact, file untouched). A streaming
    parser would bound the parse peak itself.
  - `.h` sniffing is a heuristic: prefixed char literals
    (`L'::'`, `u8'…'`) are not stripped, so a C header
    containing one can sniff as C++ (language label plus a
    C++ parse of a C header; the grammar-error fallback
    still protects C-only syntax). Markers inside
    line-continuation comments and `#if 0` blocks are
    likewise visible to the sniffer. Every `.h` file is
    grammar-parsed twice per rescan in pass 1 (sniff),
    and every C/C++ file is read twice per scan.
  - Deduplication is per parsed file: cross-file
    declaration/definition pairs (prototype, specifier
    forward/definition, Rust file-module children in other
    files) both survive as symbols. Both locations are
    legitimate; MCP consumers get them grouped by
    qualified name with locations capped at 50 per group
    / 500 per page and truncation labelled (the 500 cap
    fills in page order after a one-per-group floor, so
    later groups can starve to one location; the caps
    bound response size and freshness reads, not the
    underlying group scan, which has no usable index).
  - Same-line overloads are stored since schema v3
    (run-009, see above); the remaining same-line bounds
    are narrower. Identical-parameter prototype
    redeclarations still deduplicate to one symbol
    (run-008 H9/H10 prototype dedup, intended — it
    applies on distinct lines too), and the heuristic
    fallback parser's line-anchored regex never matches
    a second declaration on the same line, so same-line
    pairs in heuristic-parsed files still emit only the
    first (pre-existing). Legacy rows migrated from v2
    carry `start_column=0` until the first post-migration
    (`jxpi-6` or later) scan reparses their file. Column values are
    parser-native offsets (byte for Tree-sitter/Python,
    character for the heuristic parser), so columns are
    comparable within a file, not across parsers.
  - Schema v3 migration residual lows (run-009 audits,
    assessed non-blocking): a concurrent writer with
    database write access who hand-flips `user_version`
    from 2 to 3 during the backup window, to an invalid
    v3 claimant shape, can make that one open succeed
    (the concurrent-migration path); the next plain
    reopen refuses it byte-identically, the backup
    retains v2, and no data is lost — a shape check on
    that path is the noted cheap hardening. A
    `start_column` column declared `INTEGER NOT NULL`
    can still hold TEXT/REAL values through SQLite type
    affinity; declared type is validated, stored values
    are not. A core-shaped database claiming
    `user_version` 0 or negative migrates to v3
    (backup-first, data preserved) instead of refusing.
    CHECK/FK-action/default/STRICT/WITHOUT-ROWID shape
    on a hand-altered `symbols` table is normalized to
    the canonical v3 definition by the rebuild (data
    preserved; the backup retains the original).
    Garbage/truncated databases fail closed but raise
    raw `sqlite3` errors rather than `SafetyError`, a
    partial backup left by a kill during backup is
    indistinguishable by name (restore refuses it on
    integrity), and a concurrent opener during a
    rebuild longer than the 15 s busy timeout gets a
    locked-database error naming its backup and must
    retry.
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
    most 64 ancestors are exact. This bound is accepted
    (run-008 D2): a fixed cap and exact prefix linkage
    are mathematically incompatible beyond it, and no
    consumer harm was demonstrated.
  - CommonJS extraction is contained to top-level
    `exports.<prop>`, `module.exports.<prop>`, and
    `module.exports = <function>` with function values,
    and shadowed roots now suppress emission file-wide.
    Deep chains (`exports.x.y`), subscript/computed
    left-hand sides, alias roots, nested-scope assignments,
    `Object.assign(exports, …)` as a binding, and
    destructuring re-exports stay unemitted.
  - Rust fn-local `const`/`type`/`static` items stay
    unemitted (locals are outside the symbol model in
    every language); top-level and mod-level items now
    extract.
  - The quadratic secret patterns remain importable
    (`SECRET_PATTERNS[3]` and `UNQUOTED_SECRET_PATTERN`)
    as the frozen equivalence reference, clearly commented
    "do not apply to untrusted-length text"; `redact()`
    skips pattern 3 by magic index (`index == 3`), so
    reordering the tuple would silently re-enable the DoS
    or skip a live pattern. No in-tree caller applies
    them. Identity-based skipping is deferred hardening.
  - Non-literal computed JS/TS names (`[Symbol.iterator]`
    fields), interface index signatures, object-literal
    non-function `pair` values, and destructured/rest
    parameter-property patterns extract no symbol (no
    static name exists for the first two).
  - Two body definitions of one specifier name in a file
    are both kept fail-safe (primary template versus
    explicit specialisation share the stripped name
    `Box`); specifier dedup never merges two bodies.
  - Go qualified receivers drop the package
    (`pkg.S[T]` → `S.Run`): methods cannot be defined on
    foreign-package types in valid Go, so this is
    best-effort on invalid code. Unresolvable receivers
    stay bare methods.
  - The Python constant model stays bounded: module-scope
    `__all__` extracts, and `self.UPPER` assignments inside
    `__init__` extract as kind `field` (D3, see above), but
    attribute assignments in other methods, non-`self`
    receivers, other dunders (`__version__`), and lowercase
    annotated variables extract no symbol. The per-file scan guard covers
    `IntegrityError` only by design; other storage faults
    abort CLI scans visibly (the watcher survives them via
    its broader `sqlite3.Error` catch), and the guard's
    `index_errors` text is schema-only identifiers
    inserted without a redaction pass (verified to carry
    no source text).
  - Dedup normalisation is fail-safe where spellings differ
    beyond its rules: array parameters now normalise to
    pointer form (including multi-dimensional), but other
    spelling differences keep both symbols rather than
    merging. East-const spellings merge correctly
    (qualifier collection is position-independent;
    QA-verified `const S&` declaration with `S const&`
    definition yields one symbol, while `const` versus
    non-`const` and `S&` versus `S&&` stay distinct).
  - Incremental graph resolution is exact in relationship
    set, but presentation order can churn in
    importer-heavy states (rank churn; traverse truncation
    swaps only on high-degree unresolved nodes). The
    incremental resolver still loads all import rows
    repo-wide (`all_imports`); an import-heavy 50k-file
    repo's affected-computation price is unmeasured (the
    synthetic corpus has no imports, so its affected set
    is 1). The directories table is rebuilt only on
    deletion/invalidation, initial, or post-crash scans:
    a directories table corrupted outside the indexer is
    not repaired by a modify-only scan, but is repaired
    by the next deletion/invalidation/post-crash scan or
    by a force scan (which re-stores every file and
    re-adds every parent).
  - Cold search latency: the first FTS/LSA execution
    after a scan sequence or restart includes page-fault
    warm-up of the ~1 GB 50k database (cold FTS median
    1110.4 ms vs warm 88.2 ms in the final protocol);
    warm values are the measured criterion. LSA exact
    cosine search is linear in indexed chunks (p50
    ~296–348 ms at 61,881 chunks; 500 ms breach projected
    near ~85k chunks); no approximate vector index.
  - A parser-revision bump (most recently `jxpi-7` with
    D3) reparses every file on the next scan, and
    changed-file storage is delete-then-reinsert across
    tables several of which lack a `file_id`-leading
    index, so the one-time reparse is superlinear in
    corpus size (measured 25.7 ms/file at 2k files,
    ~113 ms/file at 10k; see run-009 section). Steady
    state is unaffected. `file_id` indexes on the
    delete-path tables are the noted fix, unexecuted.
  - Database storage amplification on crafted long-name
    shapes is pre-existing and unchanged: a 259,620 B
    source shape (four files, ~1000-char qualified names)
    produced a 322 MB database + 20 MB sidecar, dominated
    by indexes over long qualified names. Symbol/index
    storage, not scope-entry memory; recorded for a
    possible separate assessment.
  - Pathological nesting degrades per symbol, never
    file-wide, and stays linear: declarator/scope bounds
    (32), the namespace/class classification sets
    (prefixes capped at depth 64 and 1024 chars — beyond
    them, qualified-scope classification falls back to
    `method` while direct definitions are unaffected),
    the qualified-name composition cap above, Ruby scope
    segments (iterative, capped at 4096), stack-carried
    gate checks with no per-node parent walks, and a
    `MemoryError` handler that degrades the file to
    heuristic extraction instead of escaping. The worst
    measured crafted cases on the validation VM (50,000
    nested Rust mods; 20,000 nested C++ structs) parse in
    about 1–2 s with name bytes bounded by
    symbols × 1024.
  - Pre-existing grammar/error-tree residuals: an
    unparenthesised Ruby scope receiver
    (`def M::C.build`) misparses under the pinned grammar
    to a `M.C` method at confidence 0.4 (the parenthesised
    form extracts correctly). `generator_function_declaration`
    is never emitted (absent from the extraction node
    kinds; report-only residual R8).
  - `parser_revision(language)` ignores its argument
    (every language shares `jxpi-7`, consistent as a cache
    key, with the scope hash folded in for C/C++), and a
    direct `parse()` consumer sees a stale Python revision
    stamp that the indexer overwrites when storing.
  - Pretrained neural embeddings remain unverified: only
    the local LSA backend is tested, and verifying a
    neural model needs an approved model download (no
    download code exists). Windows/macOS behaviour,
    including the Watchdog backends there, remains
    unverified for lack of a host (see "Still untested").
    Both gated items' status is unchanged by run-008.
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
| Python AST, declarations, static relationships | Yes — including uppercase annotated (`AnnAssign`) and tuple/list constants, the `parse()`-exit same-line duplicate collapse after run-007, and module-scope `__all__` after run-008, and `self.UPPER` fields in `__init__` after D3 | Dynamic behavior and full type resolution remain incomplete; attribute assignments outside `__init__` and lowercase annotated variables stay outside the constant model |
| Requested language classification | Yes | Rich language coverage requires more tested adapters |
| Tree-sitter | Partial — runtime tested on Linux (tree-sitter 0.25.2, language-pack 0.13.0; 10-language probe plus F1–F9 and G1–G6 samples via `tree_sitter_parse()` directly, see "Tree-sitter runtime check" and the run-006/run-007 sections); C/C++ declarator names, prototypes, operators including conversion operators, gated specifiers with forward/definition dedup, namespace-qualified classification, template stripping, Ruby classes/modules/singletons, JS/TS arrow/function/generator bindings, TS parameter properties and class/interface fields (kind `field`, including string/literal-computed names after run-008), contained CommonJS assignment exports with shadowed-root suppression, Rust impl/trait methods, `mod` qualification, associated and top-level/mod-level `const`/`type`/`static`, Ruby singleton-owner scopes, C++ friend forwards, array-parameter and template-specialisation dedup, doubled-head declarators, cross-file namespace/class classification (D1-B) with `.h` content sniffing, and Go receiver-qualified methods extract after the 2026-12-19, 2026-12-21, and 2026-12-21–23 fixes (parser revision `jxpi-7` after D3; last full suite **547 passed** with parsers, **272 passed + 275 skipped** without, see D3 section) | Bounded syntax-level extraction (see "Known limitations"): cross-file classification bounded by scope caps with labelled per-file fallback, `.h` sniff heuristic (`L'::'` can mislabel a C header), cross-file decl/def duplicates remain (grouped with 50/500 location caps in MCP), same-line overloads stored since schema v3 (identical-parameter redeclarations still dedup; heuristic parser still emits only the first same-line declaration), qualified-name composition capped at 64 ancestors / 1024 chars with parent-prefix linkage best-effort beyond the cap (accepted bound), CommonJS beyond the contained shapes unmapped, non-literal computed names and index signatures unmapped, `generator_function_declaration` unemitted; not runtime tested on Windows/macOS |
| API/database extraction | Tested supported declarations | Comprehensive schemas, middleware, migrations and ORM relations remain partial |
| Architecture reports with evidence | Yes, all 20 topics | Unknowns remain where evidence is insufficient |
| Full-text and real semantic/hybrid search | Yes, LSA | Pretrained neural model not installed or tested |
| Investigation and decision memory | Yes | Test verification is the saving agent's recorded assertion |
| Incremental updates, recovery, polling, freshness | Yes — polling/reconciliation and Watchdog live `Observer` delivery both tested on Linux (`test_watcher_live_observer_create_modify_delete`: create/modify/delete reflected through debounce with `backend == "watchdog"`; per-file storage-failure guard and watcher `sqlite3.Error` survival tested); incremental graph resolution after run-008/run-010 (affected-neighbourhood rebuild, 2,000-step mutation fuzz zero mismatches, full-rebuild fallbacks) | Syntax-tree edit reuse not implemented; presentation order can churn in importer-heavy states; externally corrupted `directories` repaired only by deletion/invalidation/post-crash/force scan; Watchdog backends on Windows/macOS unexercised |
| Git metadata | Branch and dirty-source tests | Commit hash reading implemented; no user repository commits created |
| MCP | All 39 tools exercised over stdio on Windows; 39 listed with a subset exercised on Linux | Data payloads use a validated JSON envelope rather than a distinct typed model for every result row |
| Skill and global instruction policy | Bundle and isolated install verified | Live user installation blocked; Codex restart required afterward |
| Security check and SQLite integrity | Passed on actual validation data; body-scale redaction linear after run-008 H1 (64 KB keyword run ~3 ms, equivalence fuzz 0 mismatches) | Pattern-based secret detection and process-tree listener audit have stated limits; retained quadratic patterns must not be applied to untrusted-length text (magic-index skip); sidecar scope names unredacted inside the 0700 storage root, load-parse peak Low |
| Backups/restoration | Yes | Filesystem protection; no application-level encryption |
| Unix compatibility | Linux: Yes — executed (see "Linux validation"); empty/relative `XDG_DATA_HOME` ignored per the XDG spec after the 2026-12-19 fix; relative `JXPI_HOME` absolutized in `default_home()` (`expanduser().absolute()`) after the 2026-12-21 run-006 fix; home-path handling unchanged in run-007/run-008; DB file re-tightened to 0600 on every open after run-008 | macOS/BSD not exercised; Windows modes unchanged by the POSIX fix; directory/database permissions (0700/0600) verified on Linux after the fix above; storage validation still rejects in-repository and symlinked destinations |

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
