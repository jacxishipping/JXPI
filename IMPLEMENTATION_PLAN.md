# JXPI implementation plan

## Environment and constraints

- Inspected 2026-11-29: empty workspace, Windows 11 build 26100, Python 3.12.7,
  SQLite 3.45.3 with FTS5, Codex CLI 0.172.0, about 138 GiB free.
- Pydantic, MCP SDK, NumPy and pytest are present. Typer, Tree-sitter and Watchdog
  require installation. No embedding models are cached. No MCP servers configured.
- This session permits writes only to this workspace and temporary directories.
  Runtime data must be external; use an external temporary data home for validation.
  Prepare a non-destructive installer for user-level locations and test it in an
  isolated temporary home if live installation is denied.
- Never commit, push, modify unrelated projects, download pretrained models without
  authorization, or replace existing configuration without explicit consent.

## Phases and verification gates

1. **Foundation**: package/CLI, typed TOML settings, safe external paths, normalized
   versioned SQLite schema and FTS5, repository registry/discovery, exclusions,
   redaction and storage isolation. Test registry, transactions, path attacks and
   initialization before continuing.
2. **Indexing**: streamed safe traversal, Python AST and Tree-sitter adapters with
   honest fallback status, symbols/imports/calls, APIs/models/configuration/docs,
   hash-based transactional replacement and recovery. Test realistic multilingual
   fixtures, parse failures, relationships and source evidence.
3. **Intelligence**: evidence-based architecture, graph traversal, offline local
   embedding backend (trained LSA and optional pretrained local inference), hybrid
   ranking, source freshness checks, investigation/decision memory and compact
   task context. Test retrieval relevance, stale invalidation and persistence.
4. **MCP**: SDK stdio server, bounded strict typed tools, pagination and validated
   writes. Run a real SDK client/server handshake and exercise tools.
5. **Skill/integration**: complete project-intelligence skill and reference/helper
   scripts; additive installer with config backup, collision handling and verifier.
   Validate skill, run helpers and test isolated Codex configuration.
6. **Automation**: debounced Watchdog, Git metadata/change tracking, interrupted job
   recovery, reconciliation, backups/restore and signal-safe shutdown. Test file
   changes/deletions/renames/branches and backup round trips.
7. **Validation**: full pytest suite, CLI/MCP smoke tests, actual external database,
   self-index, security audit, bounded performance benchmark, installation and usage
   documentation, measured operational report with explicit remaining limitations.

## Engineering choices

Use sqlite3 directly for explicit transactional control; SQLAlchemy is unnecessary
for a single SQLite backend. Use a SQLite adjacency graph and synchronized vectors
in the same database so file replacement is atomic. Keep source-derived facts,
heuristic inferences and durable human/agent knowledge distinct. Native Python AST
has the strongest analysis; Tree-sitter structural analysis and heuristic extraction
must expose their limitations. Retrieval always rechecks referenced source hashes.

## Completion tracking

Detailed executed checks and material limitations are recorded in VALIDATION.md.
User-level installation and pretrained downloads depend on actual environment
permissions and user authorization; prepared artifacts alone are not installation.

## Execution record

All seven phases have working implementations and executed validation gates.
Foundation, source indexing, local LSA/FTS5 retrieval, relationship queries,
architecture evidence, durable memory, all 39 stdio MCP tools, skill installation
in an isolated home, polling automation, schema upgrades, recovery, backups and
security checks were exercised. Latest full suite: 23 passed, one Windows symlink
fixture skipped. Ruff and skill validation passed; the wheel and local CLI install
were exercised. Real data/report paths and a capability-by-capability assessment
are in VALIDATION.md.

The session's permission boundary prevents production LocalAppData and user skill
installation. Network restrictions prevent optional dependencies. Neural model
downloads were not authorized. Those are pending, not silently substituted with
claims of successful installation or complete language semantics.
