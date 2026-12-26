"""Явний ReAct-цикл із budget, timeout, loop detection та MCP-executor."""

import asyncio
import json
import os
from collections import Counter
from pathlib import Path

from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_openai import ChatOpenAI

from guardrails import input_guardrail, output_guardrail, tool_guardrail
from observability import span


def model():
    return ChatOpenAI(model=os.getenv("OPENAI_MODEL", "gpt-4.1-mini"),
        base_url=os.getenv("OPENAI_BASE_URL") or None, timeout=30, max_retries=1)


async def structured(schema, messages):
    """Native structured output з валідованим JSON fallback для gateway."""
    try:
        return await model().with_structured_output(schema).ainvoke(messages)
    except (ValueError, NotImplementedError):
        instruction = "Поверни лише JSON без markdown за схемою: " + json.dumps(schema.model_json_schema(), ensure_ascii=False)
        answer = await model().ainvoke([SystemMessage(content=instruction)] +
            [HumanMessage(content=str(messages))])
        text = str(answer.content).strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[1].rsplit("```", 1)[0].strip()
        return schema.model_validate_json(text)


async def react(agent, query, executor):
    prompt = (Path(__file__).parent / "prompts" / f"{agent}.txt").read_text()
    client = MultiServerMCPClient({"domain": {"transport": "http",
        "url": os.getenv("MCP_URL", "http://localhost:8000/mcp")}})
    tools = [tool for tool in await client.get_tools() if tool_guardrail(agent, tool.name)
             and tool.name != "create_remediation_ticket"]
    llm = model().bind_tools(tools)
    messages = [SystemMessage(content=prompt), HumanMessage(content=query)]
    repeats = Counter()
    calls, results = [], []

    async def loop():
        for step in range(int(os.getenv("AGENT_MAX_STEPS", "8"))):
            with span(agent, input={"query": query, "step": step}) as observation:
                answer = await llm.ainvoke(messages)
                observation.output = {"answer": answer.content, "tool_calls": answer.tool_calls,
                                      "usage": answer.usage_metadata}
            messages.append(answer)
            if not answer.tool_calls:
                return calls, results + [output_guardrail(str(answer.content))[0]]
            for call in answer.tool_calls:
                signature = json.dumps([call["name"], call["args"]], sort_keys=True)
                repeats[signature] += 1
                if repeats[signature] > 2:
                    raise RuntimeError("Виявлено повторюваний tool loop")
                if not tool_guardrail(agent, call["name"]):
                    raise PermissionError("Tool поза роллю агента")
                try:
                    result = await executor(agent, call["name"], call["args"])
                except ValueError:
                    result = "Аргументи tool некоректні; виправте їх або уточніть запит"
                safe, _ = input_guardrail(result, max_len=100000)
                if not safe:
                    result = "Недовірений tool content заблоковано"
                result = output_guardrail(result)[0]
                calls.append(call["name"])
                results.append(result)
                messages.append(ToolMessage(content=result, tool_call_id=call["id"]))
        raise RuntimeError("Перевищено per-agent max_steps")

    return await asyncio.wait_for(loop(), timeout=float(os.getenv("AGENT_TIMEOUT", "120")))