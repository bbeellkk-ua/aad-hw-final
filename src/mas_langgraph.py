"""Тестований MAS-граф: demo routing та live structured supervisor."""

import json
import os
import re
import sqlite3
import asyncio
from pathlib import Path
from typing import Literal, TypedDict

from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import interrupt
from langchain_mcp_adapters.client import MultiServerMCPClient
from pydantic import BaseModel

from guardrails import input_guardrail, output_guardrail, tool_guardrail
from tools_legacy import TicketInput
from agent_runtime import react, model, structured
from hitl import approval_gate
from observability import span, traced
from security.limits import RateLimiter

LIMITER = RateLimiter()


class Plan(BaseModel):
    """Повний план ітеративного remediation-виконавця."""
    steps: list[Literal["policy", "ticket"]]


class ReplanDecision(BaseModel):
    """Рішення після виконаного кроку."""
    action: Literal["continue", "finish"]
    reasoning: str


class RouteDecision(BaseModel):
    """Структурований маршрут супервізора."""
    action: Literal["analyst", "researcher", "remediation", "general"]
    reasoning: str


class State(TypedDict, total=False):
    query: str
    current_agent: str
    results: list
    trajectory: list
    plan: list
    current_step: int
    step_count: int
    completed: bool
    pending_approval: bool
    args: dict
    summary: str
    visited: list[str]
    messages: list
    mode: str


class MAS:
    """Один graph instance на CLI invocation, зі стійкими checkpoints."""

    def __init__(self, path: Path, mode="demo", saver=None):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path, check_same_thread=False)
        self.mode = mode
        graph = StateGraph(State)
        graph.add_node("supervisor", traced("langgraph.supervisor")(self.supervisor))
        for agent in ["analyst", "researcher", "remediation", "general"]:
            graph.add_node(agent, traced("langgraph." + agent)(getattr(self, agent)))
            graph.add_conditional_edges(agent, self.next_node)
        graph.add_node("planner", traced("langgraph.planner")(self.planner))
        graph.add_node("replanner", traced("langgraph.replanner")(self.replanner))
        graph.add_edge("planner", "remediation")
        graph.add_conditional_edges("replanner", lambda state: END if state["completed"] else "remediation")
        graph.add_edge(START, "supervisor")
        graph.add_conditional_edges("supervisor", lambda state:
            "planner" if state["current_agent"] == "remediation" else state["current_agent"])
        self.app = graph.compile(checkpointer=saver or SqliteSaver(self.connection))

    def config(self, thread):
        return {"configurable": {"thread_id": thread}, "recursion_limit": 20}

    def close(self):
        self.connection.close()

    @traced("langgraph.handoff")
    def next_node(self, state):
        if state["current_agent"] == "remediation":
            return "replanner"
        return END if state.get("completed", False) else "supervisor"

    def supervisor(self, state):
        safe, query = input_guardrail(state["query"])
        if not safe:
            raise ValueError(query)
        if state.get("step_count", 0) >= 30:
            raise RuntimeError("Перевищено загальний step budget")
        visited = state.get("visited", [])
        if len(visited) >= 4:
            raise RuntimeError("Перевищено handoff budget")
        if state.get("mode", self.mode) == "live":
            from langchain_openai import ChatOpenAI
            model = ChatOpenAI(model=os.getenv("OPENAI_MODEL", "gpt-4.1-mini"),
                               base_url=os.getenv("OPENAI_BASE_URL") or None, timeout=30, max_retries=1)
            decision = model.with_structured_output(RouteDecision, method="function_calling").invoke([
                ("system", "Маршрутизуй: analyst — факти CVE/KEV/EPSS; researcher — політики/SLA; remediation — створення ticket; general — інше."),
                ("user", query + "\nУже завершені ролі: " + str(visited))])
            agent = decision.action
        else:
            agent = ("analyst" if re.search("CVE-", query, re.I) and "analyst" not in visited else
                     "researcher" if re.search("SLA|політик|правил", query, re.I) and "researcher" not in visited else
                     "remediation" if re.search("ticket|тікет", query, re.I) else
                     "researcher" if re.search("SLA|політик|правил", query, re.I) else
                     "analyst" if re.search("CVE-", query, re.I) else "general")
        if agent in visited:
            agent = "general"
        return {"current_agent": agent, "step_count": state.get("step_count", 0) + 1,
                "results": state.get("results", []), "visited": visited,
                "trajectory": state.get("trajectory", []) + [{"agent_name": "supervisor", "node": "route", "target": agent}]}

    @traced("mcp.execution", "tool")
    async def call(self, agent, name, args, approval=None):
        if not tool_guardrail(agent, name):
            raise PermissionError("Tool заборонено для агента")
        headers = {}
        if approval:
            headers = {"Authorization": "Bearer " + os.environ["MCP_ACTION_KEY"], "x-approval-id": approval}
        client = MultiServerMCPClient({"domain": {"transport": "http",
            "url": os.getenv("MCP_URL", "http://localhost:8000/mcp"), "headers": headers}})
        tools = await client.get_tools()
        with span(name, "tool", input={"agent": agent, "args": args}) as observation:
            result = await asyncio.wait_for(next(tool for tool in tools if tool.name == name).ainvoke(args), timeout=120)
            observation.output = result
        if isinstance(result, list):
            result = "\n".join(block.get("text", "") for block in result if isinstance(block, dict))
        result = str(result)
        if result.startswith("Error executing tool"):
            raise RuntimeError("MCP tool завершився помилкою")
        try:
            payload = json.loads(result)
        except ValueError:
            payload = {}
        if isinstance(payload, dict) and payload.get("ok") is False:
            raise RuntimeError("MCP повернув контрольовану помилку")
        safe, _ = input_guardrail(result, max_len=100000)
        if not safe:
            raise ValueError("Недовірений tool output заблоковано")
        return output_guardrail(result)[0]

    def result(self, state, calls, results):
        agent = state["current_agent"]
        results = state.get("results", []) + [output_guardrail(item)[0] for item in results]
        summary = output_guardrail("\n".join(results))[0]
        visited = state.get("visited", []) + [agent]
        query = state["query"]
        remaining = (("analyst" not in visited and bool(re.search("CVE-", query, re.I))) or
            ("researcher" not in visited and bool(re.search("SLA|політик|правил", query, re.I))) or
            ("remediation" not in visited and bool(re.search("ticket|тікет", query, re.I))))
        return {"results": results, "summary": summary, "completed": not remaining,
                "visited": visited, "pending_approval": False, "step_count": state.get("step_count", 0) + len(calls),
                "trajectory": state["trajectory"] + [{"agent_name": agent, "tools": calls}]}

    async def analyst(self, state):
        if state.get("mode", self.mode) == "live":
            calls, results = await react("analyst", state["query"], self.call)
            return self.result(state, calls, results)
        match = re.search(r"CVE-\d{4}-\d{4,}", state["query"], re.I)
        if not match:
            return self.result(state, [], ["Уточніть CVE"])
        calls = ["get_vulnerability_details", "check_cisa_kev", "get_epss_score"]
        results = []
        for name in calls:
            results.append(await self.call("analyst", name, {"cve_id": match.group().upper()}))
        return self.result(state, calls, results)

    async def researcher(self, state):
        if state.get("mode", self.mode) == "live":
            calls, results = await react("researcher", state["query"], self.call)
            return self.result(state, calls, results)
        result = await self.call("researcher", "search_knowledge", {"query": state["query"]})
        return self.result(state, ["search_knowledge"], [result])

    async def planner(self, state):
        steps = ["policy", "ticket"]
        if state.get("mode", self.mode) == "live":
            plan = await structured(Plan, [
                ("system", "Склади remediation plan. Дозволені policy та ticket; policy перед ticket."),
                ("user", state["query"])])
            if plan.steps != steps:
                raise ValueError("План має пройти policy перед ticket")
        return {"plan": steps, "current_step": 0, "completed": False,
                "trajectory": state["trajectory"] + [{"agent_name": "remediation", "node": "planner", "plan": steps}]}

    async def remediation(self, state):
        if state.get("plan") and state.get("current_step", 0) == 0:
            result = await self.call("remediation", "search_knowledge", {"query": "Правила remediation ticket"})
            return {"results": state.get("results", []) + [output_guardrail(result)[0]],
                "current_step": 1, "completed": False,
                "trajectory": state["trajectory"] + [{"agent_name": "remediation", "tools": ["search_knowledge"]}]}
        args = state.get("args")
        if not args:
            return self.result(state, [], ["Передайте параметри ticket через --args-json"])
        args = TicketInput(**args).model_dump()
        decision = approval_gate(args)
        if decision["action"] == "reject":
            return self.result(state, [], ["Ticket не створено: оператор відхилив дію"])
        args = TicketInput(**decision.get("args", args)).model_dump()
        result = await self.call("remediation", "create_remediation_ticket", args, decision["approval_id"])
        return self.result(state, ["create_remediation_ticket"], [result])

    async def replanner(self, state):
        if state.get("completed"):
            return {"completed": True}
        if "remediation" in state.get("visited", []):
            return {"completed": True}
        if state.get("mode", self.mode) == "live":
            decision = await structured(ReplanDecision, [
                ("system", "Після policy продовжуй до ticket; finish лише якщо неможливо безпечно продовжувати."),
                ("user", str(state.get("results", [])))])
            if decision.action == "finish":
                return {"completed": True, "summary": decision.reasoning}
        return {"completed": False}

    def general(self, state):
        return self.result(state, [], ["Надайте CVE, питання про SLA або запит на remediation ticket."])