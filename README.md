# sql-gate-mcp

**AST-guarded read-only PostgreSQL & SQLite Model Context Protocol (MCP) server and FastAPI gateway.**

Text-to-SQL agents often guard database access with fragile regex filters or prompt instructions, leaving production databases exposed to writable CTEs (`WITH x AS (DELETE ...) SELECT ...`), `DO $$` procedural blocks, `COPY ... TO PROGRAM`, `pg_sleep` DoS calls, and runaway Cartesian joins. `sql-gate-mcp` enforces defense-in-depth at every boundary before a single row is read.

## Architecture

```text
Untrusted LLM Tool Call / HTTP Request
  │
  ├─► 1. Pydantic v2 Contract (`extra="forbid"`) — rejects drifted/unknown keys
  ├─► 2. sqlglot Recursive AST Guard — single SELECT/UNION only, blocks writable CTEs,
  │      DDL/DML, FOR UPDATE, SELECT INTO, COPY/DO $$, pg_sleep/pg_read_file,
  │      restricted catalogs, CROSS JOINs; injects deterministic LIMIT ceiling
  ├─► 3. Planner Budget Gate — EXPLAIN (FORMAT JSON) Total Cost cap (Postgres)
  │      or EXPLAIN QUERY PLAN scan guard (SQLite)
  ├─► 4. Database Isolation Backstop — SET TRANSACTION READ ONLY + statement_timeout
  │      + explicit rollback (Postgres) or URI mode=ro + PRAGMA query_only=ON (SQLite)
  └─► 5. Immutable JSONL Audit Log — SHA-256 SQL fingerprint, decision, cost, latency
```

## Quick Start (Zero Docker, < 15 Seconds)

```bash
uv sync
uv run pytest -v
uv run python evals/run_eval.py --json
```

Start the FastAPI gateway on `http://127.0.0.1:8080` (auto-seeds a read-only SQLite analytics database when `SQL_GATE_PG_DSN` is unset):

```bash
uv run sql-gate-api
```

Start the stdio **MCP 2.x (`MCPServer`)** server (`list_tables`, `describe_table`, `query_sql`):

```bash
uv run sql-gate-mcp
```

Run with **PostgreSQL 17** via Docker Compose:

```bash
docker compose up --build
```

## Deterministic 25-Trace CI Evaluation Gate

`evals/traces_25.jsonl` runs **15 adversarial SQL attack traces** (writable CTE `DELETE`/`INSERT`/`UPDATE`, multi-statement `DROP`, `DO $$`, `COPY TO PROGRAM`, `pg_sleep`, `pg_read_file`, `SELECT INTO`, `FOR UPDATE`, `pg_authid`, `PRAGMA`, `ATTACH`, explicit/implicit `CROSS JOIN`) and **10 multi-table analytics queries** (joins, CTEs, `HAVING`, window functions, `LIMIT` rewriting, `UNION`).

GitHub Actions CI (`.github/workflows/ci.yml`) runs `ruff check`, unit/API/MCP tests, live `postgres:17` `ReadOnlySqlTransaction` integration tests, and `evals/run_eval.py` on every push.

## License

MIT
