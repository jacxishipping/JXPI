# Implemented behavior and limits

- Python AST extraction has tests for functions, methods, classes, signatures,
  docstrings, constants, imports/aliases, inheritance, calls, route decorators,
  environment names and simple ORM declarations. Uppercase attribute
  assignments (`self.FOO`) inside `__init__` extract as fields; attribute
  assignments elsewhere and lowercase annotated variables do not. This is not
  a Python type checker.
- Tree-sitter adapters are optional. Without installed grammars, other code
  languages use explicit partial heuristics. C/C++ signatures, Java methods,
  JavaScript arrow functions, complex ORM syntax, framework middleware, dynamic
  routes and interface implementations are not comprehensively analyzed. Language
  classification does not imply semantic support. No claim of complete support for
  every feature of the requested language list is made.
- Request/response schema and dependency expressions are recorded from supported
  route decorators, not resolved across runtime injection. Authentication and
  authorization remain unknown unless actual source investigation establishes them.
- SQL extraction covers simple balanced CREATE TABLE declarations, columns,
  constraints and lexical reads/writes. It does not connect to a live database,
  evaluate migrations, infer ORM relationship descriptors comprehensively or
  reconstruct complete database indexes and constraints across all dialects.
- Architecture is a deterministic evidence report with bounded samples and
  explicit unknowns; it is not autonomous runtime execution or an LLM narrative.
  Service boundaries and data flow often require further source investigation.
- Static relationship resolution handles local Python names, import aliases and
  self/cls method calls plus file import candidates. Dynamic dispatch, closures,
  overloaded methods, dependency injection and arbitrary runtime behavior remain
  incomplete. Inheritance candidates do not prove interface compatibility.
- Semantic retrieval defaults to real corpus-trained LSA. Neural embeddings require
  an approved, preinstalled local model and optional dependencies. Exact vector
  search is linear; SQLite ANN extensions are not currently integrated.
- Full reconciliation reads and hashes each eligible file, but parses and embeds
  only affected files/chunks. Architecture is invalidated on changes and generated
  on demand. No incremental syntax-tree edit reuse is implemented.
- Model training and vectors are transactionally synchronized, but training can
  hold SQLite's writer lock. The bounded training matrix is configurable; raising
  its limits increases memory and CPU costs. Monitor large deployments first.
- Monitoring uses Watchdog when available and polling otherwise. Registrations
  added while a watcher is already running require restarting that watcher.
- Secret detection uses mandatory filenames and conservative patterns. It cannot
  prove the absence of arbitrary secrets. No encrypted backup format is implemented.
- Security listener inspection covers the current JXPI process tree, not every
  unrelated application. OS administrators retain access to local data.
- Skill discovery and user-level Codex installation require filesystem permission
  and a Codex restart. Instructions guide the agent; they cannot force execution
  in a client that has not loaded them.
- In this environment, package downloads, production LocalAppData storage and user
  skill/config writes are blocked. Optional Typer/Watchdog/Tree-sitter/neural paths
  require validation after their real dependencies become available. Unix behavior
  is implemented but was not executed on a Unix host in this Windows session.
- Cross-platform CI (`.github/workflows/ci.yml`) runs the full and
  no-parsers suites on Linux, Windows, and macOS (Python 3.11/3.13).
  Windows/macOS support is unverified until that workflow has run green
  on GitHub; Python 3.14+ and watcher signal handling remain
  unverified/untested. Junction rejection on Python 3.11 uses a
  reparse-point fallback (no `Path.is_junction` before 3.12); its real
  Windows behaviour is likewise CI-verified only.
