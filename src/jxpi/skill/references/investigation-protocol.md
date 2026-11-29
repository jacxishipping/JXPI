# Investigation memory

Save a meaningful reusable investigation using a structured record: repository,
title, problem, symptoms, root cause, relevant symbols, evidence, failed approaches,
successful approach, tests actually performed, verification results and status.
Evidence uses repository-relative paths and positive line numbers; JXPI records
current source hashes and rejects a caller-supplied stale hash.

OPEN and INVESTIGATING are appropriate for unverified leads. CONFIRMED requires
verified evidence, a root cause and verification results. RESOLVED additionally
requires a successful approach and executed tests. Verification is the saving
agent's assertion; JXPI validates source evidence but does not run the recorded tests.
Never upgrade a suggestion to a verified solution. Use REJECTED or SUPERSEDED for
disproven or obsolete findings. Update an existing record rather than duplicating it.

On retrieval, compare recorded evidence hashes with current files and recheck the
solution's assumptions. A previously passing test does not establish current
behavior. Secret values must never appear in records, evidence or test output.
