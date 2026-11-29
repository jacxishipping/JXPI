# Retrieval protocol

Match the actual repository root, not just its basename. Duplicate repository
names require an ID or full root. Check health, schema integrity and source
freshness; a recent scan timestamp alone does not establish freshness.

Start with `get_coding_context(repository, task, max_chars)` and 5–10 focused search
results. Narrow by repository, language, framework or path before broadening.
Results carry exact file references, line ranges, hashes, parser status, confidence
and freshness. Inspect current source even for fresh results. Stale opt-in results
show current source lines but their indexed symbols and rankings may be obsolete.

Use callers/callees and impact tools to explore dependencies. Dynamic dispatch and
unresolved calls make the static graph incomplete. No returned caller does not
establish that a function is unused. Graph edges marked stale require reindexing.
Reference search returns textual candidates, not resolved semantic references.

Semantic search uses either corpus-trained LSA or an installed local neural model.
LSA has no pretrained language knowledge; combine it with keywords and symbols.
The initial training sample is bounded. New chunks use the frozen projection;
explicitly retrain when the project vocabulary changes materially.

For cross-project reuse, identify repository and exact source path. Compare runtime,
dependency versions, licensing, APIs, data assumptions and permissions. Follow the
active repository's decisions; do not silently import another project's conventions.
