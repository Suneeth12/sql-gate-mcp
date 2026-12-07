"""Live PostgreSQL 17 integration tests (executed in GitHub Actions CI against postgres:17)."""

from __future__ import annotations

import os
from pathlib import Path

import psycopg
import pytest

from sql_gate_mcp.audit import AuditLogger
from sql_gate_mcp.backends import PostgresBackend
from sql_gate_mcp.engine import SqlGateEngine
from sql_gate_mcp.models import GuardPolicy, QueryRequest

PG_DSN = os.environ.get("SQL_GATE_TEST_PG_DSN", "").strip()
pytestmark = pytest.mark.skipif(not PG_DSN, reason="Set SQL_GATE_TEST_PG_DSN to run live Postgres 17 tests.")


@pytest.fixture(scope="module")
def seeded_pg_dsn() -> str:
    with psycopg.connect(PG_DSN, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("DROP TABLE IF EXISTS pg_orders;")
        cur.execute(
            "CREATE TABLE pg_orders (id SERIAL PRIMARY KEY, region TEXT NOT NULL, amount_cents INT NOT NULL);"
        )
        cur.execute(
            "INSERT INTO pg_orders (region, amount_cents) VALUES ('BLR', 50000), ('HYD', 35000), ('BLR', 42000);"
        )
    return PG_DSN


def test_postgres_readonly_explain_cost_and_writable_cte_rejection(seeded_pg_dsn: str, tmp_path: Path) -> None:
    engine = SqlGateEngine(
        backend=PostgresBackend(seeded_pg_dsn),
        policy=GuardPolicy(dialect="postgres", max_rows=50, max_explain_cost=10_000.0, statement_timeout_ms=2000),
        audit_logger=AuditLogger(tmp_path / "pg_audit.jsonl"),
    )

    assert "pg_orders" in engine.list_tables()
    ok = engine.execute_query(
        QueryRequest(sql="SELECT region, SUM(amount_cents) AS total FROM pg_orders GROUP BY region ORDER BY total DESC")
    )
    assert ok.ok is True
    assert ok.explain is not None and ok.explain.backend == "postgres"
    assert ok.rows[0]["region"] == "BLR" and ok.rows[0]["total"] == 92000

    blocked = engine.execute_query(
        QueryRequest(sql="WITH d AS (DELETE FROM pg_orders RETURNING id) SELECT * FROM d")
    )
    assert blocked.ok is False
    assert blocked.rule_id == "FORBIDDEN_AST_NODE"

    # Verify DB-level READ ONLY backstop directly even if AST layer is bypassed.
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        engine.backend.execute_readonly("DELETE FROM pg_orders", timeout_ms=2000)
