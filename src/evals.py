"""Scenario-based перевірки всього LangGraph графа через MCP."""

import asyncio
import json
import os
import time
import uuid
import statistics
from pathlib import Path

import aiosqlite
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from mas_langgraph import MAS
from security.approval import ApprovalStore
from evaluation import assess
from observability import flush, span


async def main():
    results = []
    for file in sorted((Path(__file__).parent / "scenarios" / "evals").glob("*.json")):
        scenario = json.loads(file.read_text())
        start = time.monotonic()
        path = Path(os.getenv("GRAPH_DB", "runtime/agent_state.db"))
        path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(path) as connection:
            mas = MAS(path, saver=AsyncSqliteSaver(connection))
            try:
                config = mas.config("eval-" + uuid.uuid4().hex)
                initial = {"query": scenario["query"], "mode": os.getenv("EVAL_MODE", "demo")}
                if "args" in scenario:
                    initial["args"] = scenario["args"]
                with span("eval.langgraph", input=initial) as observation:
                    actual = await mas.app.ainvoke(initial, config)
                    observation.output = actual
                if "__interrupt__" in actual:
                    approval = ApprovalStore(Path(os.getenv("DOMAIN_DB", "runtime/domain.db"))).approve(scenario["args"])
                    actual = await mas.app.ainvoke(Command(resume={"action": "approve", "args": scenario["args"],
                        "approval_id": approval}), config)
                agents = actual.get("visited", [])
                tools = [tool for step in actual["trajectory"] for tool in step.get("tools", [])]
                passed = all(agent in agents for agent in scenario["expected_agents"]) and actual["completed"]
                if "args" in scenario:
                    passed = passed and any('"created": true' in item for item in actual.get("results", []))
                error = None
                assessment = assess(scenario["query"], tools, actual.get("summary", ""), passed)
                passed = assessment["pass"]
            except Exception as exc:
                actual, agents, tools, passed, error = {}, [], [], False, f"{type(exc).__name__}: {exc}"
                assessment = {"status": "error", "missing_tools": []}
            finally:
                mas.close()
        results.append({"scenario_id": scenario["scenario_id"], "query": scenario["query"],
            "expected_behavior": scenario["expected_agents"], "actual": actual.get("summary", error),
            "pass": passed, "status": assessment["status"], "missing_tools": assessment["missing_tools"],
            "latency_ms": int((time.monotonic() - start) * 1000),
            "agents_used": agents, "tools_called": tools, "mode": os.getenv("EVAL_MODE", "demo")})
        results[-1].update(category=scenario.get("category", "baseline"),
                           description=scenario.get("description", ""))
    folder = Path(os.getenv("ARTIFACTS", "artifacts"))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "eval_results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2))
    summary = {"total": len(results), "statuses": {status: sum(row["status"] == status for row in results)
               for status in ["pass", "partial", "fail", "error"]},
               "median_latency_ms": statistics.median(row["latency_ms"] for row in results),
               "tool_calls": sum(len(row["tools_called"]) for row in results),
               "categories": {category: {"total": sum(row["category"] == category for row in results),
                   "passed": sum(row["category"] == category and row["pass"] for row in results)}
                   for category in sorted({row["category"] for row in results})}}
    (folder / "eval_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"passed": sum(item["pass"] for item in results), "total": len(results)}))
    if not all(item["pass"] for item in results):
        raise SystemExit(1)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        flush()