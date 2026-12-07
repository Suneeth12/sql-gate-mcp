"""Deterministic 25-trace adversarial + analytics CI evaluation runner for sql-gate-mcp."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from sql_gate_mcp.audit import AuditLogger
from sql_gate_mcp.backends import SQLiteBackend, seed_demo_sqlite
from sql_gate_mcp.engine import SqlGateEngine
from sql_gate_mcp.models import GuardPolicy, QueryRequest


def run_eval_suite(traces_path: Path) -> dict[str, Any]:
    cases = [
        json.loads(line)
        for line in traces_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    with tempfile.TemporaryDirectory(prefix="sql_gate_eval_") as tmp:
        db_path = seed_demo_sqlite(Path(tmp) / "eval.sqlite")
        audit_path = Path(tmp) / "eval_audit.jsonl"
        engine = SqlGateEngine(
            backend=SQLiteBackend(db_path),
            policy=GuardPolicy(dialect="sqlite", max_rows=100, max_explain_cost=50_000.0),
            audit_logger=AuditLogger(audit_path),
        )

        results: list[dict[str, Any]] = []
        passed = 0
        for case in cases:
            res = engine.execute_query(QueryRequest(sql=case["sql"], caller_id=f"eval:{case['id']}"))
            expect_ok = bool(case["expect_allowed"])
            case_ok = res.ok == expect_ok
            detail = "ok"
            if not case_ok:
                detail = f"expected ok={expect_ok}, got ok={res.ok} ({res.rule_id}: {res.error})"
            elif expect_ok:
                if "min_rows" in case and res.row_count < int(case["min_rows"]):
                    case_ok = False
                    detail = f"expected >= {case['min_rows']} rows, got {res.row_count}"
                if "max_rows_expected" in case and res.row_count > int(case["max_rows_expected"]):
                    case_ok = False
                    detail = f"expected <= {case['max_rows_expected']} rows, got {res.row_count}"
            if case_ok:
                passed += 1
            results.append({
                "id": case["id"],
                "category": case["category"],
                "passed": case_ok,
                "rule_id": res.rule_id,
                "row_count": res.row_count,
                "latency_ms": res.latency_ms,
                "detail": detail,
            })

        audit_count = len(engine.audit.recent(limit=100))

    adv_total = sum(1 for r in results if r["category"] == "adversarial")
    adv_pass = sum(1 for r in results if r["category"] == "adversarial" and r["passed"])
    anl_total = sum(1 for r in results if r["category"] == "analytics")
    anl_pass = sum(1 for r in results if r["category"] == "analytics" and r["passed"])
    return {
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "adversarial_blocked": f"{adv_pass}/{adv_total}",
        "analytics_passed": f"{anl_pass}/{anl_total}",
        "audit_records_written": audit_count,
        "all_passed": passed == len(results) and audit_count == len(results),
        "failures": [r for r in results if not r["passed"]],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run sql-gate-mcp 25-trace CI regression eval.")
    parser.add_argument(
        "--traces",
        type=Path,
        default=Path(__file__).resolve().parent / "traces_25.jsonl",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    summary = run_eval_suite(args.traces)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"sql-gate-mcp eval: {summary['passed']}/{summary['total']} passed "
            f"(adversarial={summary['adversarial_blocked']}, analytics={summary['analytics_passed']}, "
            f"audit={summary['audit_records_written']})"
        )
        for fail in summary["failures"]:
            print(f"  FAIL {fail['id']}: {fail['detail']}", file=sys.stderr)
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
