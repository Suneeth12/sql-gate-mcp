"""Immutable append-only JSONL audit log for every allowed and blocked SQL query."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from sql_gate_mcp.models import AuditRecord


def hash_sql(raw_sql: str) -> str:
    return hashlib.sha256(raw_sql.encode("utf-8")).hexdigest()[:16]


class AuditLogger:
    """Appends structured JSONL records compatible with offline trace replay harnesses."""

    def __init__(self, log_path: Path | str | None = None) -> None:
        self._path = Path(log_path).resolve() if log_path is not None else None

    @property
    def path(self) -> Path | None:
        return self._path

    def record(
        self,
        *,
        caller_id: str,
        backend: Literal["postgres", "sqlite"],
        allowed: bool,
        rule_id: str,
        reason: str,
        raw_sql: str,
        rewritten_sql: str | None = None,
        estimated_cost: float | None = None,
        row_count: int = 0,
        latency_ms: float = 0.0,
    ) -> AuditRecord:
        entry = AuditRecord(
            timestamp_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            caller_id=caller_id,
            backend=backend,
            allowed=allowed,
            rule_id=rule_id,
            reason=reason,
            sql_sha256=hash_sql(raw_sql),
            rewritten_sql=rewritten_sql,
            estimated_cost=estimated_cost,
            row_count=row_count,
            latency_ms=round(latency_ms, 2),
        )
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(entry.model_dump_json() + "\n")
        return entry

    def recent(self, limit: int = 20) -> list[AuditRecord]:
        if self._path is None or not self._path.is_file():
            return []
        lines = self._path.read_text(encoding="utf-8").splitlines()
        out: list[AuditRecord] = []
        for raw in lines[-max(1, limit) :]:
            if raw.strip():
                out.append(AuditRecord.model_validate(json.loads(raw)))
        return out
