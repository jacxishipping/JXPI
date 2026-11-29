# Architecture and decision memory

Separate verified declarations, supported inferences, unverified assumptions and
unknowns. Evidence includes files, line numbers and hashes. A route declaration
does not establish deployed routing; an ORM model does not establish the live
database schema; an authentication-like name does not prove enforcement.

Use architecture reports as an investigation map. Inspect source for lifecycle,
data flow, authorization, error handling and deployment semantics that the
deterministic analyzer cannot establish. Compare documentation with implementation;
record suspected discrepancies as inferences until verified.

Decision records include context, problem, alternatives, selected solution,
reasoning, trade-offs, affected components and status. Proposed decisions are not
binding. Preserve Accepted decisions unless current requirements justify changing
them; use Deprecated or Superseded to explain obsolescence. Do not infer approval
of a proposed architectural change from an existing memory record.
