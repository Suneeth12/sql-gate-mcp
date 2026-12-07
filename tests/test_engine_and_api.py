"""End-to-end tests for SqlGateEngine, FastAPI HTTP gateway, FastMCP tools, and 25-trace evals."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from evals.run_eval import run_eval_suite
from sql_gate_mcp.api import create_app
from sql_gate_mcp.audit import AuditLogger
from sql_gate_mcp.backends import SQLiteBackend, seed_demo_sqlite
from sql_gate_mcp.engine import SqlGateEngine
from sql_gate_mcp.mcp_server import create_mcp_server
from sql_gate_mcp.models import GuardPolicy, QueryRequest


def _make_engine(tmp_path: Path, *, max_cost: float = 50_000.0) -> SqlGateEngine:
    db_path = seed_demo_sqlite(tmp_path / "analytics.sqlite")
    return SqlGateEngine(
        backend=SQLiteBackend(db_path),
        policy=GuardPolicy(dialect="sqlite", max_rows=50, max_explain_cost=max_cost),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
    )


def test_pydantic_forbids_unknown_request_keys() -> None:
    with pytest.raises(ValidationError):
        QueryRequest.model_validate({"sql": "SELECT 1", "bypass_guard": True})


def test_engine_executes_analytics_enforces_cost_budget_and_writes_audit(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path)
    assert set(engine.list_tables()) == {"customers", "order_items", "orders", "products"}
    schema = engine.describe_table("orders")
    assert any(c.name == "total_cents" for c in schema.columns)

    ok_res = engine.execute_query(
        QueryRequest(sql="SELECT region, COUNT(*) AS cnt FROM customers GROUP BY region", caller_id="test-suite")
    )
    assert ok_res.ok is True
    assert ok_res.row_count == 3
    assert ok_res.explain is not None

    tight_engine = _make_engine(tmp_path, max_cost=1.0)
    cost_res = tight_engine.execute_query(QueryRequest(sql="SELECT * FROM orders", caller_id="budget-test"))
    assert cost_res.ok is False
    assert cost_res.rule_id == "COST_CEILING_EXCEEDED"

    recent = engine.audit.recent(limit=10)
    assert len(recent) >= 2
    assert any(r.allowed is True and r.caller_id == "test-suite" for r in recent)


def test_fastapi_gateway_endpoints(tmp_path: Path) -> None:
    app = create_app(_make_engine(tmp_path))
    client = TestClient(app)

    assert client.get("/health").json()["backend"] == "sqlite"
    assert "orders" in client.get("/schema").json()["tables"]
    assert client.get("/schema/does_not_exist").status_code == 404

    good = client.post("/query", json={"sql": "SELECT sku FROM products ORDER BY id", "max_rows": 2})
    assert good.status_code == 200
    assert good.json()["ok"] is True
    assert good.json()["row_count"] == 2

    blocked = client.post("/query", json={"sql": "DELETE FROM orders"})
    assert blocked.status_code == 200
    assert blocked.json()["ok"] is False
    assert blocked.json()["rule_id"] == "DISALLOWED_STATEMENT"

    bad_payload = client.post("/query", json={"sql": "SELECT 1", "extra_drift": 123})
    assert bad_payload.status_code == 422

    assert len(client.get("/audit/recent").json()) == 2


def test_mcp_server_tools_wire_cleanly(tmp_path: Path) -> None:
    server = create_mcp_server(_make_engine(tmp_path))
    tool_names = {t.name for t in server._tool_manager.list_tools()}
    assert {"list_tables", "describe_table", "query_sql"}.issubset(tool_names)


def test_full_25_trace_eval_suite_passes_100_percent() -> None:
    traces_file = Path(__file__).resolve().parents[1] / "evals" / "traces_25.jsonl"
    summary = run_eval_suite(traces_file)
    assert summary["total"] == 25
    assert summary["all_passed"] is True
    assert summary["adversarial_blocked"] == "15/15"
    assert summary["analytics_passed"] == "10/10"
