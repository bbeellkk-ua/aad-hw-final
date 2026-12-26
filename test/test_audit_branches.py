"""Кожна HITL decision/error гілка виконується через справжній graph."""

from contextlib import contextmanager
import aiosqlite
import pytest
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from mas_langgraph import MAS
from observability import Payload, sanitize


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["approve", "edit", "reject", "invalid", "missing-approval"])
async def test_all_hitl_audit_branches(tmp_path, monkeypatch, action):
    events = []
    @contextmanager
    def capture(name, kind="agent", input=None):
        payload = Payload()
        try:
            yield payload
        finally:
            events.append({"name": name, "input": sanitize(input), "output": sanitize(payload.output)})
    monkeypatch.setattr("observability.span", capture)
    ticket = {"cve_id": "CVE-2021-44228", "service": "payments", "priority": "high",
              "owner": "platform", "deadline": "2027-01-01"}
    path = tmp_path / "state.db"
    async with aiosqlite.connect(path) as db:
        mas = MAS(path, saver=AsyncSqliteSaver(db))
        calls = []
        async def tool(agent, name, args, approval=None):
            calls.append((name, args))
            return "verified"
        mas.call = tool
        try:
            config = mas.config(action)
            initial = await mas.app.ainvoke({"query": "Створи ticket", "args": ticket}, config)
            assert initial["__interrupt__"]
            decision = {"action": "approve" if action == "missing-approval" else action}
            if action != "missing-approval":
                decision["approval_id"] = "private-approval"
            if action == "edit":
                decision["args"] = dict(ticket, priority="critical")
            if action in {"invalid", "missing-approval"}:
                with pytest.raises(ValueError):
                    await mas.app.ainvoke(Command(resume=decision), config)
            else:
                result = await mas.app.ainvoke(Command(resume=decision), config)
                assert result["completed"]
                assert (calls[-1][0] == "create_remediation_ticket") == (action != "reject")
                if action == "edit":
                    assert calls[-1][1]["priority"] == "critical"
            names = {event["name"] for event in events}
            assert {"langgraph.supervisor", "langgraph.planner", "langgraph.remediation",
                    "langgraph.replanner", "hitl.gate"} <= names
            assert "private-approval" not in str(events)
        finally:
            mas.close()