# Implementation architecture

CLI and stdio MCP share `Service`. The registry owns repository identity; indexing
never executes project code. SQLite is accessed directly with per-operation
connections, foreign keys, WAL, a 15-second busy timeout and explicit transactions.
Schema migrations 1–2 are recorded atomically; version 2 upgrades the incremental
scan marker/index while preserving existing data. Newer databases are rejected.
FTS5 triggers synchronize chunks with the external-content search table.

```mermaid
flowchart TD
  Codex --> Skill[project-intelligence skill]
  Skill --> MCP[stdio MCP SDK server]
  CLI --> Service
  MCP --> Service
  Service --> Registry
  Service --> Indexer
  Service --> Retrieval
  Service --> Graph
  Service --> Architecture
  Service --> Memory
  Indexer --> Parsers[Python AST / optional Tree-sitter / explicit fallbacks]
  Indexer --> SQLite[(External SQLite: facts, chunks, FTS5, graph, vectors, memory)]
  Retrieval --> SQLite
  Retrieval --> Source[Current source: bounded reads and hash checks]
  Retrieval --> Embeddings[Local LSA / optional local neural inference]
  Graph --> SQLite
  Architecture --> Source
  Architecture --> SQLite
  Memory --> SQLite
  Watcher[Watchdog / reconciliation polling] --> Indexer
```

Index traversal is streamed and excludes nested project roots, dependencies,
generated data and sensitive files. A bounded worker pool reads and parses small
batches. Each file's facts, chunks, graph edges and obsolete vectors are replaced
atomically. Scan-job IDs identify unseen deletions without keeping the entire
repository in memory. Graph resolution occurs after reconciliation; dynamic and
external calls remain unresolved. Rename inference requires an identical hash.

The adjacency graph models repository containment, declarations, imports, exports,
static calls, inheritance, declared APIs, dependencies, database references and
lexical SQL reads/writes. Traversal is bounded by depth and edge count. It does not
pretend to solve receiver types or dynamic dispatch. Architecture reports cover
20 topics and retain unknowns where deterministic evidence is insufficient.

Local LSA stores a vocabulary, IDF weights, learned projection and generation in
SQLite. Vectors and chunk hashes share the same database and transactions; a
separate vectors.db is unnecessary. Exact cosine search streams vectors, retaining
only top candidates. Hybrid ranking combines reciprocal ranks, cosine similarity,
exact phrase boosts and freshness; symbol search is available separately. It is
not a claim of state-of-the-art neural semantic understanding or ANN scalability.

Investigations and decisions are durable, validated records separate from facts
derived from source. Source evidence hashes are checked when saving and reading.
Only saving agents can assert test verification; JXPI never executes supplied tests.

MCP requests use strict Pydantic models, bounded arguments and explicit tool
annotations. Responses use a strict JSON envelope (`ok`, `data`, `error`,
`next_offset`); data shapes reflect the specific operation. There is no arbitrary
SQL, shell, filesystem browsing, repository registration or network transport tool.
Read operations have a 30-second server deadline. Writes are serialized where
needed and use the configured 300-second client deadline; a running writer is
never falsely reported as cancelled by a thread timeout.
