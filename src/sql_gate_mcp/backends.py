"""Dual-backend DBBackend protocol: zero-Docker SQLite + production PostgreSQL 17 (psycopg v3)."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal, Protocol

from sql_gate_mcp.models import ExplainPlanSummary, SchemaColumn, SchemaTable

_DEMO_SEED_SQL = """
CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    tier TEXT NOT NULL,
    region TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY,
    sku TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,
    unit_price_cents INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    status TEXT NOT NULL,
    total_cents INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY,
    order_id INTEGER NOT NULL REFERENCES orders(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL,
    line_total_cents INTEGER NOT NULL
);
INSERT OR IGNORE INTO customers (id, name, tier, region, created_at) VALUES
    (1, 'Aarav Labs', 'enterprise', 'BLR', '2026-01-12'),
    (2, 'Kaveri Systems', 'growth', 'HYD', '2026-02-03'),
    (3, 'Deccan Cloud', 'enterprise', 'BLR', '2026-03-19'),
    (4, 'Vindhya Data', 'starter', 'PUN', '2026-04-08'),
    (5, 'Narmada AI', 'growth', 'HYD', '2026-05-15');
INSERT OR IGNORE INTO products (id, sku, category, unit_price_cents) VALUES
    (10, 'MCP-GATE-PRO', 'security', 49000),
    (11, 'EVAL-RUNNER', 'reliability', 29000),
    (12, 'CTX-PACK-STD', 'retrieval', 19000),
    (13, 'TRACE-REPLAY', 'observability', 35000);
INSERT OR IGNORE INTO orders (id, customer_id, status, total_cents, created_at) VALUES
    (100, 1, 'paid', 98000, '2026-06-01'),
    (101, 2, 'paid', 48000, '2026-06-05'),
    (102, 1, 'paid', 35000, '2026-07-02'),
    (103, 3, 'paid', 147000, '2026-07-18'),
    (104, 4, 'refunded', 19000, '2026-08-04'),
    (105, 5, 'paid', 64000, '2026-09-10');
INSERT OR IGNORE INTO order_items (id, order_id, product_id, quantity, line_total_cents) VALUES
    (1000, 100, 10, 2, 98000),
    (1001, 101, 11, 1, 29000),
    (1002, 101, 12, 1, 19000),
    (1003, 102, 13, 1, 35000),
    (1004, 103, 10, 3, 147000),
    (1005, 104, 12, 1, 19000),
    (1006, 105, 11, 1, 29000),
    (1007, 105, 13, 1, 35000);
"""


class DBBackend(Protocol):
    dialect: Literal["postgres", "sqlite"]

    def list_tables(self) -> list[str]: ...
    def describe_table(self, table_name: str) -> SchemaTable: ...
    def explain(self, sql: str, *, timeout_ms: int) -> ExplainPlanSummary: ...
    def execute_readonly(self, sql: str, *, timeout_ms: int) -> tuple[list[str], list[dict[str, Any]]]: ...


def seed_demo_sqlite(db_path: Path | str) -> Path:
    """Create and seed a realistic read-only analytics fixture SQLite database."""
    target = Path(db_path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(target)) as conn:
        conn.executescript(_DEMO_SEED_SQL)
        conn.commit()
    return target


class SQLiteBackend:
    """Zero-Docker SQLite backend enforcing PRAGMA query_only = ON and EXPLAIN QUERY PLAN checks."""

    dialect: Literal["postgres", "sqlite"] = "sqlite"

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path).resolve()
        if not self._db_path.is_file():
            seed_demo_sqlite(self._db_path)

    @contextlib.contextmanager
    def _connect_ro(self) -> Iterator[sqlite3.Connection]:
        uri = f"{self._db_path.as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON;")
            yield conn
        finally:
            conn.close()

    def list_tables(self) -> list[str]:
        with self._connect_ro() as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            return [str(r["name"]) for r in rows]

    def describe_table(self, table_name: str) -> SchemaTable:
        known = self.list_tables()
        if table_name not in known:
            raise KeyError(f"Unknown table: {table_name}")
        with self._connect_ro() as conn:
            rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
            cols = [
                SchemaColumn(name=str(r["name"]), data_type=str(r["type"] or "TEXT"), nullable=not bool(r["notnull"]))
                for r in rows
            ]
            return SchemaTable(name=table_name, columns=cols)

    def explain(self, sql: str, *, timeout_ms: int) -> ExplainPlanSummary:
        with self._connect_ro() as conn:
            rows = conn.execute(f"EXPLAIN QUERY PLAN {sql}").fetchall()
            details = [str(r["detail"]) for r in rows]
            scan_count = sum(1 for d in details if d.upper().startswith("SCAN "))
            # Two+ unindexed nested SCAN nodes indicate a potential Cartesian scan.
            has_cartesian = scan_count >= 3
            estimated_cost = float(max(1, len(details)) * 100.0 + scan_count * 250.0)
            return ExplainPlanSummary(
                backend="sqlite",
                estimated_cost=estimated_cost,
                has_cartesian_scan=has_cartesian,
                plan_summary=" | ".join(details) or "NO PLAN",
            )

    def execute_readonly(self, sql: str, *, timeout_ms: int) -> tuple[list[str], list[dict[str, Any]]]:
        with self._connect_ro() as conn:
            cur = conn.execute(sql)
            cols = [d[0] for d in (cur.description or [])]
            rows = [dict(r) for r in cur.fetchall()]
            return cols, rows


class PostgresBackend:
    """Production PostgreSQL backend using psycopg v3 with READ ONLY tx, statement_timeout, and EXPLAIN JSON."""

    dialect: Literal["postgres", "sqlite"] = "postgres"

    def __init__(self, dsn: str) -> None:
        if not dsn.strip():
            raise ValueError("PostgreSQL DSN must not be empty.")
        self._dsn = dsn

    def _connect(self) -> Any:
        import psycopg

        return psycopg.connect(self._dsn, autocommit=False)

    def list_tables(self) -> list[str]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY table_name"
            )
            result = [str(r[0]) for r in cur.fetchall()]
            conn.rollback()
            return result

    def describe_table(self, table_name: str) -> SchemaTable:
        known = self.list_tables()
        if table_name not in known:
            raise KeyError(f"Unknown table: {table_name}")
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(
                "SELECT column_name, data_type, is_nullable "
                "FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = %s ORDER BY ordinal_position",
                (table_name,),
            )
            cols = [
                SchemaColumn(name=str(r[0]), data_type=str(r[1]), nullable=(str(r[2]).upper() == "YES"))
                for r in cur.fetchall()
            ]
            conn.rollback()
            return SchemaTable(name=table_name, columns=cols)

    def explain(self, sql: str, *, timeout_ms: int) -> ExplainPlanSummary:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(f"SET LOCAL statement_timeout = '{int(timeout_ms)}ms'")
            cur.execute(f"EXPLAIN (FORMAT JSON) {sql}")
            raw_plan = cur.fetchone()[0]
            plan_list = json.loads(raw_plan) if isinstance(raw_plan, str) else raw_plan
            top = plan_list[0]["Plan"]
            total_cost = float(top.get("Total Cost", 0.0))
            node_type = str(top.get("Node Type", "Unknown"))
            conn.rollback()
            return ExplainPlanSummary(
                backend="postgres",
                estimated_cost=total_cost,
                has_cartesian_scan=("Nested Loop" in node_type and total_cost > 100_000.0),
                plan_summary=f"{node_type} (Total Cost={total_cost:.2f})",
            )

    def execute_readonly(self, sql: str, *, timeout_ms: int) -> tuple[list[str], list[dict[str, Any]]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(f"SET LOCAL statement_timeout = '{int(timeout_ms)}ms'")
            cur.execute(sql)
            cols = [desc.name for desc in (cur.description or [])]
            rows = [dict(zip(cols, row, strict=False)) for row in cur.fetchall()]
            conn.rollback()
            return cols, rows
