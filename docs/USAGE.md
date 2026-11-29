# Usage examples

Cross-project queries retain repository names, exact source paths, locations,
scores, parser confidence and freshness:

```text
jxpi search "authentication permission"
jxpi search "background job" --language python
jxpi search "API client" --framework React
jxpi symbol AuthManager
jxpi semantic "how are accounts authorized"
```

Use `get_coding_context` over MCP with `{ "repository": 1, "task": "adjust account
permissions", "max_chars": 12000 }`. It returns bounded overview, architecture
claims, current source hits, symbols, dependency declarations, prior memory,
candidate tests and freshness. Follow source references before implementation.

Investigations use this JSON shape (OPEN records need only repository/title/problem):

```json
{
  "repository": 1,
  "title": "Connection retry fails",
  "problem": "An exhausted connection pool is not retried",
  "status": "INVESTIGATING",
  "symptoms": ["Requests time out"],
  "evidence": [{"path": "src/storage.py", "line": 42, "claim": "Retry boundary"}],
  "failed_approaches": [],
  "tests_performed": [],
  "verified": false
}
```

To save RESOLVED, supply root_cause, successful_approach, tests_performed,
verification_results, evidence and verified=true. Never copy this sample into a
verified resolution unless the investigation and tests actually occurred.

Decision JSON:

```json
{
  "repository": 1,
  "title": "Store intelligence in SQLite",
  "context": "The system must work offline on a single workstation",
  "problem": "Persist structured project knowledge",
  "alternatives": ["SQLite", "External database"],
  "selected_solution": "SQLite with WAL and FTS5",
  "reasoning": "Local deployment and transactional updates",
  "trade_offs": ["One concurrent writer"],
  "affected_components": ["storage", "retrieval"],
  "status": "Proposed"
}
```

Graph node names use `path::qualified_symbol`, indexed file paths, `table:name`,
`dependency:name` and `repository:ID`. `find_callers` and `find_callees` accept a
repository, node, depth (1–8), limit and minimum confidence. `trace_execution_path`
also accepts direction. Use `analyze_change_impact` to retrieve potential upstream
dependents and test candidates. Verify dynamic dependencies by inspecting source.
