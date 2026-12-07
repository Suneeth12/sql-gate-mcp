"""Core defense-in-depth SQL query orchestration engine."""

from __future__ import annotations

import os
import time
from pathlib import Path

from sql_gate_mcp.ast_guard import validate_and_rewrite_sql
from sql_gate_mcp.audit import AuditLogger
from sql_gate_mcp.backends import DBBackend, PostgresBackend, SQLiteBackend
from sql_gate_mcp.models import GuardPolicy, QueryRequest, QueryResult, SchemaTable


class SqlGateEngine:
    """Layered trust boundary: Pydantic -> sqlglot AST -> EXPLAIN budget -> READ ONLY tx -> JSONL audit."""

    def __init__(
        self,
        backend: DBBackend,
        policy: GuardPolicy | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.backend = backend
        self.policy = policy or GuardPolicy(dialect=backend.dialect)
        self.audit = audit_logger or AuditLogger()

    @classmethod
    def from_env(cls) -> SqlGateEngine:
        dsn = os.environ.get("SQL_GATE_PG_DSN", "").strip()
        audit_file = os.environ.get("SQL_GATE_AUDIT_LOG", "audit_log.jsonl").strip()
        max_cost = float(os.environ.get("SQL_GATE_MAX_COST", "50000"))
        max_rows = int(os.environ.get("SQL_GATE_MAX_ROWS", "200"))
        timeout_ms = int(os.environ.get("SQL_GATE_TIMEOUT_MS", "3000"))

        backend: DBBackend
        if dsn:
            backend = PostgresBackend(dsn)
        else:
            db_path = Path(os.environ.get("SQL_GATE_SQLITE_PATH", "demo_analytics.sqlite"))
            backend = SQLiteBackend(db_path)

        policy = GuardPolicy(
            dialect=backend.dialect,
            max_rows=max_rows,
            max_explain_cost=max_cost,
            statement_timeout_ms=timeout_ms,
        )
        return cls(backend=backend, policy=policy, audit_logger=AuditLogger(audit_file))

    def list_tables(self) -> list[str]:
        return self.backend.list_tables()

    def describe_table(self, table_name: str) -> SchemaTable:
        return self.backend.describe_table(table_name)

    def execute_query(self, request: QueryRequest) -> QueryResult:
        t0 = time.perf_counter()
        verdict = validate_and_rewrite_sql(
            request.sql,
            self.policy,
            requested_max_rows=request.max_rows,
        )
        if not verdict.allowed or not verdict.rewritten_sql:
            elapsed = (time.perf_counter() - t0) * 1000.0
            self.audit.record(
                caller_id=request.caller_id,
                backend=self.backend.dialect,
                allowed=False,
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                raw_sql=request.sql,
                latency_ms=elapsed,
            )
            return QueryResult(
                ok=False,
                rule_id=verdict.rule_id,
                error=verdict.reason,
                latency_ms=round(elapsed, 2),
            )

        try:
            plan = self.backend.explain(
                verdict.rewritten_sql,
                timeout_ms=self.policy.statement_timeout_ms,
            )
        except Exception as exc:
            elapsed = (time.perf_counter() - t0) * 1000.0
            msg = f"EXPLAIN failed: {exc}"
            self.audit.record(
                caller_id=request.caller_id,
                backend=self.backend.dialect,
                allowed=False,
                rule_id="EXPLAIN_ERROR",
                reason=msg,
                raw_sql=request.sql,
                rewritten_sql=verdict.rewritten_sql,
                latency_ms=elapsed,
            )
            return QueryResult(
                ok=False,
                rule_id="EXPLAIN_ERROR",
                error=msg,
                rewritten_sql=verdict.rewritten_sql,
                latency_ms=round(elapsed, 2),
            )

        cartesian_blocked = plan.has_cartesian_scan and not self.policy.allow_cross_join
        if plan.estimated_cost > self.policy.max_explain_cost or cartesian_blocked:
            elapsed = (time.perf_counter() - t0) * 1000.0
            reason = (
                f"Query rejected by planner budget: cost={plan.estimated_cost:.1f} "
                f"(limit={self.policy.max_explain_cost:.1f}, cartesian={plan.has_cartesian_scan})."
            )
            self.audit.record(
                caller_id=request.caller_id,
                backend=self.backend.dialect,
                allowed=False,
                rule_id="COST_CEILING_EXCEEDED",
                reason=reason,
                raw_sql=request.sql,
                rewritten_sql=verdict.rewritten_sql,
                estimated_cost=plan.estimated_cost,
                latency_ms=elapsed,
            )
            return QueryResult(
                ok=False,
                rule_id="COST_CEILING_EXCEEDED",
                error=reason,
                rewritten_sql=verdict.rewritten_sql,
                explain=plan,
                latency_ms=round(elapsed, 2),
            )

        try:
            cols, rows = self.backend.execute_readonly(
                verdict.rewritten_sql,
                timeout_ms=self.policy.statement_timeout_ms,
            )
        except Exception as exc:
            elapsed = (time.perf_counter() - t0) * 1000.0
            msg = f"Read-only execution failed: {exc}"
            self.audit.record(
                caller_id=request.caller_id,
                backend=self.backend.dialect,
                allowed=False,
                rule_id="EXECUTION_ERROR",
                reason=msg,
                raw_sql=request.sql,
                rewritten_sql=verdict.rewritten_sql,
                estimated_cost=plan.estimated_cost,
                latency_ms=elapsed,
            )
            return QueryResult(
                ok=False,
                rule_id="EXECUTION_ERROR",
                error=msg,
                rewritten_sql=verdict.rewritten_sql,
                explain=plan,
                latency_ms=round(elapsed, 2),
            )

        elapsed = (time.perf_counter() - t0) * 1000.0
        eff_limit = verdict.limit_applied or self.policy.max_rows
        self.audit.record(
            caller_id=request.caller_id,
            backend=self.backend.dialect,
            allowed=True,
            rule_id="OK",
            reason="Executed read-only query within AST and planner cost bounds.",
            raw_sql=request.sql,
            rewritten_sql=verdict.rewritten_sql,
            estimated_cost=plan.estimated_cost,
            row_count=len(rows),
            latency_ms=elapsed,
        )
        return QueryResult(
            ok=True,
            rule_id="OK",
            rewritten_sql=verdict.rewritten_sql,
            columns=cols,
            rows=rows,
            row_count=len(rows),
            truncated=(len(rows) >= eff_limit),
            explain=plan,
            latency_ms=round(elapsed, 2),
        )
