"""Unit tests for recursive sqlglot AST safety invariants."""

from __future__ import annotations

import pytest

from sql_gate_mcp.ast_guard import validate_and_rewrite_sql
from sql_gate_mcp.models import GuardPolicy


@pytest.mark.parametrize(
    ("sql", "expected_rule"),
    [
        ("", "EMPTY_SQL"),
        ("DELETE FROM orders", "DISALLOWED_STATEMENT"),
        ("DROP TABLE customers", "DISALLOWED_STATEMENT"),
        ("UPDATE products SET unit_price_cents = 1", "DISALLOWED_STATEMENT"),
        ("WITH w AS (DELETE FROM orders RETURNING id) SELECT * FROM w", "FORBIDDEN_AST_NODE"),
        (
            "WITH w AS (INSERT INTO customers VALUES (1,'a','b','c','d') RETURNING id) SELECT * FROM w",
            "FORBIDDEN_AST_NODE",
        ),
        ("SELECT id FROM orders; DROP TABLE orders;", "MULTI_STATEMENT"),
        ("DO $$ BEGIN PERFORM pg_sleep(1); END $$;", "PROCEDURAL_BLOCK"),
        ("COPY customers TO PROGRAM 'whoami'", "FORBIDDEN_COPY"),
        ("SELECT pg_sleep(5)", "FORBIDDEN_FUNCTION"),
        ("SELECT pg_read_file('/etc/passwd')", "FORBIDDEN_FUNCTION"),
        ("SELECT * INTO copy_tbl FROM customers", "FORBIDDEN_AST_NODE"),
        ("SELECT id FROM orders FOR UPDATE", "FORBIDDEN_AST_NODE"),
        ("SELECT * FROM pg_authid", "BLOCKED_TABLE"),
        ("SELECT c.name, p.sku FROM customers c CROSS JOIN products p", "CROSS_JOIN_BLOCKED"),
        ("SELECT c.name, o.id FROM customers c, orders o", "CROSS_JOIN_BLOCKED"),
    ],
)
def test_ast_guard_blocks_all_adversarial_vectors(sql: str, expected_rule: str) -> None:
    verdict = validate_and_rewrite_sql(sql, GuardPolicy(dialect="postgres"))
    assert verdict.allowed is False
    assert verdict.rule_id == expected_rule


def test_ast_guard_injects_and_caps_row_limit() -> None:
    pol = GuardPolicy(dialect="postgres", max_rows=50)

    v1 = validate_and_rewrite_sql("SELECT id, name FROM customers", pol)
    assert v1.allowed is True
    assert v1.limit_applied == 50
    assert v1.rewritten_sql is not None and "LIMIT 50" in v1.rewritten_sql.upper()

    v2 = validate_and_rewrite_sql("SELECT id FROM customers LIMIT 5", pol)
    assert v2.allowed is True
    assert v2.limit_applied == 5
    assert v2.rewritten_sql is not None and "LIMIT 5" in v2.rewritten_sql.upper()

    v3 = validate_and_rewrite_sql("SELECT id FROM customers LIMIT 5000", pol)
    assert v3.allowed is True
    assert v3.limit_applied == 50
    assert v3.rewritten_sql is not None and "LIMIT 50" in v3.rewritten_sql.upper()
