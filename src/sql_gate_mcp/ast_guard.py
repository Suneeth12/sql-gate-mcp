"""Recursive sqlglot AST safety guard enforcing strict read-only SQL invariants."""

from __future__ import annotations

import re

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from sql_gate_mcp.models import GuardPolicy, GuardVerdict

_ALLOWED_ROOT_TYPES = (exp.Select, exp.Union)

_FORBIDDEN_NODE_NAMES = (
    "Insert",
    "Update",
    "Delete",
    "Drop",
    "Alter",
    "Create",
    "Command",
    "Copy",
    "Merge",
    "TruncateTable",
    "Transaction",
    "Commit",
    "Rollback",
    "Grant",
    "Revoke",
    "Set",
    "Pragma",
    "Attach",
    "Detach",
    "Into",
    "Lock",
    "Execute",
    "ExecuteAs",
    "LoadData",
)
_FORBIDDEN_NODES: tuple[type[exp.Expression], ...] = tuple(
    cls for name in _FORBIDDEN_NODE_NAMES if (cls := getattr(exp, name, None)) is not None
)

_FORBIDDEN_FUNCTIONS = frozenset(
    {
        "pg_sleep",
        "pg_sleep_for",
        "pg_sleep_until",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "lo_import",
        "lo_export",
        "lo_from_bytea",
        "lo_get",
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "query_to_xml",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "set_config",
        "current_setting",
        "load_extension",
    }
)

_DOLLAR_BLOCK_RE = re.compile(r"\bDO\s+\$[^$]*\$", re.IGNORECASE)
_COPY_PROGRAM_RE = re.compile(r"\bCOPY\b.+\b(?:PROGRAM|TO|FROM)\b", re.IGNORECASE | re.DOTALL)


class GuardError(ValueError):
    """Raised when a query violates an AST or cost-budget invariant."""

    def __init__(self, rule_id: str, message: str) -> None:
        super().__init__(message)
        self.rule_id = rule_id


def _reject(rule_id: str, reason: str) -> GuardVerdict:
    return GuardVerdict(allowed=False, rule_id=rule_id, reason=reason)


def _extract_func_name(node: exp.Expression) -> str:
    if isinstance(node, exp.Anonymous):
        return (node.name or "").strip().lower()
    if isinstance(node, exp.Func):
        return (node.sql_name() or node.key or "").strip().lower()
    return ""


def _apply_row_limit(parsed: exp.Expression, max_rows: int) -> tuple[exp.Expression, int]:
    """Enforce a hard LIMIT ceiling on top-level SELECT or UNION without raising an existing smaller LIMIT."""
    existing = parsed.args.get("limit")
    if isinstance(existing, exp.Limit) and isinstance(existing.expression, exp.Literal):
        try:
            current_val = int(existing.expression.this)
            if 0 <= current_val <= max_rows:
                return parsed, current_val
        except ValueError:
            pass
    limited = parsed.limit(max_rows, copy=True)
    return limited, max_rows


def validate_and_rewrite_sql(
    raw_sql: str,
    policy: GuardPolicy | None = None,
    *,
    requested_max_rows: int | None = None,
) -> GuardVerdict:
    """Parse raw_sql with sqlglot and enforce fail-closed read-only AST invariants."""
    pol = policy or GuardPolicy()
    sql = raw_sql.strip()
    if not sql:
        return _reject("EMPTY_SQL", "SQL query must not be empty.")
    if _DOLLAR_BLOCK_RE.search(sql):
        return _reject("PROCEDURAL_BLOCK", "Procedural DO $$ blocks are forbidden.")
    if _COPY_PROGRAM_RE.search(sql):
        return _reject("FORBIDDEN_COPY", "COPY statements are forbidden.")

    try:
        expressions = sqlglot.parse(sql, read=pol.dialect)
    except ParseError as exc:
        return _reject("PARSE_ERROR", f"SQL failed {pol.dialect} AST parsing: {exc}")

    non_empty = [node for node in expressions if node is not None]
    if len(non_empty) != 1:
        return _reject(
            "MULTI_STATEMENT",
            f"Exactly one SQL statement is permitted (received {len(non_empty)}).",
        )

    root = non_empty[0]
    if not isinstance(root, _ALLOWED_ROOT_TYPES):
        return _reject(
            "DISALLOWED_STATEMENT",
            f"Only read-only SELECT/UNION statements are allowed (got {type(root).__name__}).",
        )

    tables: list[str] = []
    for node in root.walk():
        if isinstance(node, _FORBIDDEN_NODES):
            return _reject(
                "FORBIDDEN_AST_NODE",
                f"Forbidden SQL operation inside query AST: {type(node).__name__}.",
            )
        if isinstance(node, exp.Join):
            kind = (node.args.get("kind") or "").upper()
            on_clause = node.args.get("on")
            using_clause = node.args.get("using")
            unconstrained = kind == "CROSS" or (on_clause is None and using_clause is None and kind != "NATURAL")
            if not pol.allow_cross_join and unconstrained:
                return _reject("CROSS_JOIN_BLOCKED", "Unconstrained CROSS JOIN is blocked by policy.")
        if isinstance(node, exp.From) and len(node.args.get("expressions") or []) > 1 and not pol.allow_cross_join:
            return _reject("CROSS_JOIN_BLOCKED", "Implicit comma cross-join in FROM clause is blocked.")
        if isinstance(node, (exp.Func, exp.Anonymous)):
            fname = _extract_func_name(node)
            if fname in _FORBIDDEN_FUNCTIONS:
                return _reject("FORBIDDEN_FUNCTION", f"Function '{fname}' is blocked by security policy.")
        if isinstance(node, exp.Table):
            tname = (node.name or "").strip().lower()
            if tname:
                if tname in pol.blocked_tables:
                    return _reject("BLOCKED_TABLE", f"Access to system/restricted table '{tname}' is forbidden.")
                if tname not in tables:
                    tables.append(tname)

    effective_limit = min(pol.max_rows, requested_max_rows) if requested_max_rows else pol.max_rows
    rewritten_ast, limit_applied = _apply_row_limit(root, effective_limit)
    rewritten_sql = rewritten_ast.sql(dialect=pol.dialect)
    return GuardVerdict(
        allowed=True,
        rule_id="OK",
        reason="Passed recursive AST read-only verification.",
        rewritten_sql=rewritten_sql,
        tables_referenced=tables,
        limit_applied=limit_applied,
    )
