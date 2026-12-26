"""Live ReAct path із fake LLM, але справжнім agent loop."""

from types import SimpleNamespace
import pytest
from langchain_core.messages import AIMessage
from agent_runtime import react


@pytest.mark.asyncio
async def test_react_tool_then_answer(monkeypatch):
    class Client:
        def __init__(self, *args, **kwargs):
            pass
        async def get_tools(self):
            return [SimpleNamespace(name="get_epss_score")]
    class Model:
        def bind_tools(self, tools):
            return self
        async def ainvoke(self, messages):
            if len(messages) == 2:
                return AIMessage(content="", tool_calls=[{"name": "get_epss_score",
                    "args": {"cve_id": "CVE-2021-44228"}, "id": "one", "type": "tool_call"}])
            return AIMessage(content="Перевірено EPSS")
    monkeypatch.setattr("agent_runtime.MultiServerMCPClient", Client)
    monkeypatch.setattr("agent_runtime.model", Model)
    async def executor(agent, name, args):
        return '{"epss": "0.9"}'
    calls, results = await react("analyst", "EPSS CVE-2021-44228", executor)
    assert calls == ["get_epss_score"] and results[-1] == "Перевірено EPSS"