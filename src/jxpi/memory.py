"""Validated, durable investigations and architecture decisions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .db import Database, now
from .registry import Registry
from .security import decode_source, digest, read_source, redact


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=1000)
    line: int = Field(default=1, ge=1)
    claim: str = Field(default="", max_length=4000)
    content_hash: str | None = None


class Investigation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repository: str | int
    title: str = Field(min_length=1, max_length=300)
    problem: str = Field(min_length=1, max_length=20000)
    status: Literal["OPEN", "INVESTIGATING", "CONFIRMED", "RESOLVED", "REJECTED", "SUPERSEDED"] = (
        "OPEN"
    )
    symptoms: list[str] = Field(default_factory=list, max_length=50)
    root_cause: str = Field(default="", max_length=20000)
    relevant_symbols: list[str] = Field(default_factory=list, max_length=100)
    evidence: list[Evidence] = Field(default_factory=list, max_length=100)
    failed_approaches: list[str] = Field(default_factory=list, max_length=50)
    successful_approach: str = Field(default="", max_length=20000)
    tests_performed: list[str] = Field(default_factory=list, max_length=100)
    verification_results: str = Field(default="", max_length=20000)
    verified: bool = False

    @model_validator(mode="after")
    def validate_status(self):
        if self.status in {"CONFIRMED", "RESOLVED"} and (
            not self.verified
            or not self.evidence
            or not self.root_cause
            or not self.verification_results
        ):
            raise ValueError(
                "Confirmed/resolved records require verified evidence, root cause and verification results"
            )
        if self.status == "RESOLVED" and (not self.successful_approach or not self.tests_performed):
            raise ValueError(
                "Resolved records require a successful approach and tests actually performed"
            )
        return self


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repository: str | int
    title: str = Field(min_length=1, max_length=300)
    context: str = Field(min_length=1, max_length=20000)
    problem: str = Field(default="", max_length=20000)
    alternatives: list[str] = Field(default_factory=list, max_length=50)
    selected_solution: str = Field(min_length=1, max_length=20000)
    reasoning: str = Field(min_length=1, max_length=20000)
    trade_offs: list[str] = Field(default_factory=list, max_length=50)
    affected_components: list[str] = Field(default_factory=list, max_length=100)
    status: Literal["Proposed", "Accepted", "Deprecated", "Superseded"] = "Proposed"


class Memory:
    def __init__(self, db: Database):
        self.db = db
        self.registry = Registry(db)

    def save_investigation(
        self, record: Investigation, investigation_id: int | None = None
    ) -> dict:
        if len(record.model_dump_json()) > 262144:
            raise ValueError("Investigation exceeds the 256 KiB record budget")
        repo = self.registry.get(record.repository)
        for evidence in record.evidence:
            data, _ = read_source(
                Path(repo["root"]),
                evidence.path,
                self.db.settings.max_file_size,
                self.db.settings.exclusions,
            )
            if evidence.line > len(decode_source(data).splitlines()):
                raise ValueError("Evidence line is beyond the current source file")
            current = digest(data)
            if evidence.content_hash and evidence.content_hash != current:
                raise ValueError("Evidence hash does not match current source; re-investigate")
            evidence.content_hash = current
        details = redact(record.model_dump_json())
        timestamp = now()
        with self.db.connect() as conn:
            if investigation_id is None:
                investigation_id = conn.execute(
                    "INSERT INTO investigations(repository_id,title,problem,status,details,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                    (
                        repo["id"],
                        redact(record.title),
                        redact(record.problem),
                        record.status,
                        details,
                        timestamp,
                        timestamp,
                    ),
                ).lastrowid
            else:
                updated = conn.execute(
                    "UPDATE investigations SET title=?,problem=?,status=?,details=?,updated_at=? WHERE id=? AND repository_id=?",
                    (
                        redact(record.title),
                        redact(record.problem),
                        record.status,
                        details,
                        timestamp,
                        investigation_id,
                        repo["id"],
                    ),
                )
                if updated.rowcount != 1:
                    raise ValueError("Investigation ID does not exist in this repository")
            for table in ("investigation_findings", "bug_reports", "solutions"):
                conn.execute(f"DELETE FROM {table} WHERE investigation_id=?", (investigation_id,))
            for evidence in record.evidence:
                conn.execute(
                    "INSERT INTO investigation_findings(investigation_id,claim,evidence,verification) VALUES(?,?,?,?)",
                    (
                        investigation_id,
                        redact(evidence.claim),
                        redact(evidence.model_dump_json()),
                        "verified source hash; agent assertion"
                        if record.verified
                        else "unverified",
                    ),
                )
            conn.execute(
                "INSERT INTO bug_reports(investigation_id,symptoms,root_cause) VALUES(?,?,?)",
                (investigation_id, redact(json.dumps(record.symptoms)), redact(record.root_cause)),
            )
            if record.successful_approach:
                conn.execute(
                    "INSERT INTO solutions(investigation_id,approach,tests,verified) VALUES(?,?,?,?)",
                    (
                        investigation_id,
                        redact(record.successful_approach),
                        redact(json.dumps(record.tests_performed)),
                        int(record.verified),
                    ),
                )
        return self.get("investigations", investigation_id)

    def save_decision(self, record: Decision, decision_id: int | None = None) -> dict:
        if len(record.model_dump_json()) > 262144:
            raise ValueError("Decision exceeds the 256 KiB record budget")
        repo = self.registry.get(record.repository)
        timestamp = now()
        with self.db.connect() as conn:
            if decision_id is None:
                decision_id = conn.execute(
                    "INSERT INTO architecture_decisions(repository_id,title,context,status,details,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                    (
                        repo["id"],
                        redact(record.title),
                        redact(record.context),
                        record.status,
                        redact(record.model_dump_json()),
                        timestamp,
                        timestamp,
                    ),
                ).lastrowid
            else:
                updated = conn.execute(
                    "UPDATE architecture_decisions SET title=?,context=?,status=?,details=?,updated_at=? WHERE id=? AND repository_id=?",
                    (
                        redact(record.title),
                        redact(record.context),
                        record.status,
                        redact(record.model_dump_json()),
                        timestamp,
                        decision_id,
                        repo["id"],
                    ),
                )
                if updated.rowcount != 1:
                    raise ValueError("Decision ID does not exist in this repository")
        return self.get("architecture_decisions", decision_id)

    def _table(self, table: str) -> str:
        if table not in {"investigations", "architecture_decisions"}:
            raise ValueError("Unsupported memory collection")
        return table

    def get(self, table: str, record_id: int) -> dict:
        rows = self.db.rows(f"SELECT * FROM {self._table(table)} WHERE id=?", (record_id,))
        if not rows:
            raise ValueError("Memory record not found")
        record = rows[0]
        record["details"] = json.loads(record["details"])
        # Prior agent verification is a recorded assertion, never a new test execution.
        record["verification_origin"] = (
            "recorded by the saving agent; JXPI validates source evidence, not test execution"
        )
        if table == "investigations":
            root = Path(self.registry.get(record["repository_id"])["root"])
            for evidence in record["details"]["evidence"]:
                try:
                    data, _ = read_source(
                        root,
                        evidence["path"],
                        self.db.settings.max_file_size,
                        self.db.settings.exclusions,
                    )
                    evidence["freshness"] = (
                        "fresh" if digest(data) == evidence["content_hash"] else "stale"
                    )
                except (OSError, ValueError):
                    evidence["freshness"] = "unavailable"
        return record

    def search(
        self,
        table: str,
        query: str = "",
        repository: str | int | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> list[dict]:
        if len(query) > 2000 or not 1 <= limit <= 100 or not 0 <= offset <= 10000:
            raise ValueError("Invalid memory query or pagination")
        sql = f"SELECT id FROM {self._table(table)} WHERE (instr(lower(title),lower(?))>0 OR instr(lower(details),lower(?))>0)"
        args = [query, query]
        if repository is not None:
            sql += " AND repository_id=?"
            args.append(self.registry.get(repository)["id"])
        sql += " ORDER BY updated_at DESC,id DESC LIMIT ? OFFSET ?"
        args.extend([limit, offset])
        return [self.get(table, r["id"]) for r in self.db.rows(sql, tuple(args))]
