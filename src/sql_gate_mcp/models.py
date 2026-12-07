"""Strict Pydantic v2 trust-boundary contracts for sql-gate-mcp."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class GuardPolicy(BaseModel):
    """Fail-closed execution limits enforced across AST and database layers."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dialect: Literal["postgres", "sqlite"] = "postgres"
    max_rows: int = Field(default=200, ge=1, le=1000)
    max_explain_cost: float = Field(default=50_000.0, gt=0.0)
    statement_timeout_ms: int = Field(default=3_000, ge=50, le=30_000)
    allow_cross_join: bool = False
    blocked_tables: frozenset[str] = frozenset(
        {
            "pg_authid",
            "pg_shadow",
            "pg_roles",
            "pg_user",
            "pg_settings",
            "pg_hba_file_rules",
            "sqlite_master",
        }
    )


class QueryRequest(BaseModel):
    """Untrusted SQL query request entering via MCP tool or HTTP API."""

    model_config = ConfigDict(extra="forbid")

    sql: str = Field(min_length=1, max_length=8_192)
    max_rows: int | None = Field(default=None, ge=1, le=1000)
    caller_id: str = Field(default="anonymous", min_length=1, max_length=128)


class GuardVerdict(BaseModel):
    """Deterministic AST verification outcome."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    reason: str
    rule_id: str
    rewritten_sql: str | None = None
    tables_referenced: list[str] = Field(default_factory=list)
    limit_applied: int | None = None


class ExplainPlanSummary(BaseModel):
    """Database query planner pre-execution cost summary."""

    model_config = ConfigDict(extra="forbid")

    backend: Literal["postgres", "sqlite"]
    estimated_cost: float
    has_cartesian_scan: bool = False
    plan_summary: str


class QueryResult(BaseModel):
    """Structured response emitted to MCP tools and HTTP callers."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    rule_id: str = "OK"
    error: str | None = None
    rewritten_sql: str | None = None
    columns: list[str] = Field(default_factory=list)
    rows: list[dict[str, Any]] = Field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    explain: ExplainPlanSummary | None = None
    latency_ms: float = 0.0


class SchemaColumn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    data_type: str
    nullable: bool = True


class SchemaTable(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    columns: list[SchemaColumn] = Field(default_factory=list)


class AuditRecord(BaseModel):
    """Immutable JSONL execution trace emitted for every allowed or blocked query."""

    model_config = ConfigDict(extra="forbid")

    timestamp_utc: str
    caller_id: str
    backend: Literal["postgres", "sqlite"]
    allowed: bool
    rule_id: str
    reason: str
    sql_sha256: str
    rewritten_sql: str | None = None
    estimated_cost: float | None = None
    row_count: int = 0
    latency_ms: float = 0.0
