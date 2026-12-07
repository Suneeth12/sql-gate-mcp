"""Model Context Protocol (MCP 2.x MCPServer) exposing read-only schema and AST-guarded SQL tools."""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer

from sql_gate_mcp.engine import SqlGateEngine
from sql_gate_mcp.models import QueryRequest


def create_mcp_server(engine: SqlGateEngine | None = None) -> MCPServer:
    """Create an MCP 2.x server wired to the provided (or env-configured) SqlGateEngine."""
    active_engine = engine or SqlGateEngine.from_env()
    server = MCPServer("sql-gate-mcp")

    @server.tool()
    def list_tables() -> list[str]:
        """List readable user tables available in the configured database."""
        return active_engine.list_tables()

    @server.tool()
    def describe_table(table_name: str) -> dict[str, Any]:
        """Return column names, types, and nullability for an allowlisted user table."""
        return active_engine.describe_table(table_name).model_dump()

    @server.tool()
    def query_sql(sql: str, max_rows: int | None = None, caller_id: str = "mcp-client") -> dict[str, Any]:
        """Execute a strictly read-only SQL query verified by sqlglot AST + EXPLAIN cost budget."""
        req = QueryRequest(sql=sql, max_rows=max_rows, caller_id=caller_id)
        return active_engine.execute_query(req).model_dump()

    return server


def main() -> None:
    server = create_mcp_server()
    server.run()


if __name__ == "__main__":
    main()
