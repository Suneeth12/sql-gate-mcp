"""FastAPI HTTP gateway mirroring sql-gate-mcp tools with strict Pydantic v2 validation."""

from __future__ import annotations

import os
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException

from sql_gate_mcp.engine import SqlGateEngine
from sql_gate_mcp.models import QueryRequest, QueryResult


def create_app(engine: SqlGateEngine | None = None) -> FastAPI:
    active_engine = engine or SqlGateEngine.from_env()
    app = FastAPI(
        title="sql-gate-mcp",
        version="0.1.0",
        description="AST-guarded read-only PostgreSQL & SQLite gateway with EXPLAIN cost ceilings.",
    )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "backend": active_engine.backend.dialect,
            "max_rows": active_engine.policy.max_rows,
            "max_explain_cost": active_engine.policy.max_explain_cost,
        }

    @app.get("/schema")
    def list_schema() -> dict[str, list[str]]:
        return {"tables": active_engine.list_tables()}

    @app.get("/schema/{table_name}")
    def describe_table(table_name: str) -> dict[str, Any]:
        try:
            return active_engine.describe_table(table_name).model_dump()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/query", response_model=QueryResult)
    def run_query(request: QueryRequest) -> QueryResult:
        return active_engine.execute_query(request)

    @app.get("/audit/recent")
    def recent_audit(limit: int = 20) -> list[dict[str, Any]]:
        clamped = max(1, min(limit, 100))
        return [rec.model_dump() for rec in active_engine.audit.recent(limit=clamped)]

    return app


def main() -> None:
    host = os.environ.get("SQL_GATE_HOST", "127.0.0.1")
    port = int(os.environ.get("SQL_GATE_PORT", "8080"))
    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
