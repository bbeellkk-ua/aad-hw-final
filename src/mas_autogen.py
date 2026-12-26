"""Незалежна AutoGen MAS: scoped MCP, state save/load та зовнішній HITL."""

import argparse
import asyncio
import json
import os
import time
from pathlib import Path

from autogen_agentchat.agents import AssistantAgent
from autogen_agentchat.conditions import MaxMessageTermination, TextMentionTermination
from autogen_agentchat.teams import SelectorGroupChat
from autogen_ext.models.openai import OpenAIChatCompletionClient
from autogen_ext.tools.mcp import McpWorkbench, StreamableHttpServerParams

from guardrails import input_guardrail, output_guardrail, tool_guardrail
from tools_legacy import TicketInput
from security.approval import ApprovalStore
from observability import span, flush, traced, sanitize
from security.limits import PersistentRateLimiter
from state_store import TeamStore
from evaluation import assess


@traced("autogen.cli")
async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["start", "resume", "approve", "reject", "edit", "state"])
    parser.add_argument("--thread", required=True)
    parser.add_argument("--query", default="")
    parser.add_argument("--args-json")
    args = parser.parse_args()
    started = time.monotonic()
    allowed, reason = PersistentRateLimiter(os.getenv("LIMIT_DB", "runtime/limits.db")).check(args.thread)
    if not allowed:
        raise ValueError(reason)
    folder = Path(os.getenv("AUTOGEN_STATE", "runtime/autogen"))
    folder.mkdir(parents=True, exist_ok=True)
    if not args.thread.replace("-", "").replace("_", "").isalnum():
        raise ValueError("Некоректний thread ID")
    path = folder / (args.thread + ".json")
    store = TeamStore(folder / "teams.db")
    state = store.load(args.thread)
    if not state and path.exists():
        state = json.loads(path.read_text())
        store.save(args.thread, state)
    if args.command == "state":
        print(json.dumps(state, ensure_ascii=False, indent=2))
        return
    url = os.getenv("MCP_URL", "http://localhost:8000/mcp")
    if args.command not in {"start", "resume"}:
        if not state.get("pending"):
            raise ValueError("Немає pending approval")
        if args.command == "reject":
            state.update(pending=False, result="Ticket відхилено")
        else:
            ticket = TicketInput(**(json.loads(args.args_json) if args.command == "edit" else state["args"])).model_dump()
            approval = ApprovalStore(Path(os.getenv("DOMAIN_DB", "runtime/domain.db"))).approve(ticket)
            headers = {"Authorization": "Bearer " + os.environ["MCP_ACTION_KEY"], "x-approval-id": approval}
            async with McpWorkbench(StreamableHttpServerParams(url=url, headers=headers)) as workbench:
                with span("autogen.remediation", input=ticket) as observation:
                    result = await workbench.call_tool("create_remediation_ticket", ticket)
                    observation.output = str(result)
                if result.is_error:
                    raise RuntimeError("MCP execution failed")
                state.update(pending=False, result=output_guardrail(str(result))[0])
    else:
        if state and args.command == "start":
            raise ValueError("Thread уже існує")
        if args.command == "resume" and (not state.get("team") or state.get("pending")):
            raise ValueError("Resume потребує завершену збережену team без pending approval")
        safe, query = input_guardrail(args.query)
        if not safe:
            raise ValueError(query)
        model = OpenAIChatCompletionClient(model=os.getenv("OPENAI_MODEL", "gpt-4.1-mini"),
            api_key=os.environ["OPENAI_API_KEY"], base_url=os.getenv("OPENAI_BASE_URL") or "https://api.openai.com/v1",
            model_info={"vision": False, "function_calling": True, "json_output": True,
                        "family": "unknown", "structured_output": True})
        try:
            async with McpWorkbench(StreamableHttpServerParams(url=url)) as workbench:
                schemas = await workbench.list_tools()
                agents = []
                for role in ["analyst", "researcher", "remediation"]:
                    tools = []
                    for schema in schemas:
                        name = schema["name"]
                        if not tool_guardrail(role, name) or name == "create_remediation_ticket":
                            continue
                        # Кожна closure прив’язана до конкретної ролі й tool.
                        def make_tool(role, name, schema):
                            async def execute(**kwargs):
                                if not tool_guardrail(role, name):
                                    raise PermissionError("Tool заборонено")
                                with span("autogen." + name, "tool", input=kwargs) as observation:
                                    result = await workbench.call_tool(name, kwargs)
                                    observation.output = str(result)
                                if result.is_error:
                                    raise ValueError("MCP tool error")
                                text = str(result)
                                if not input_guardrail(text, max_len=100000)[0]:
                                    raise ValueError("Недовірений tool output заблоковано")
                                return output_guardrail(text)[0]
                            from autogen_core.tools import BaseTool
                            from pydantic import create_model
                            fields = {key: (str, ...) for key in schema["parameters"]["properties"]}
                            arguments = create_model(name + "Args", **fields)
                            class ScopedTool(BaseTool):
                                def __init__(self):
                                    super().__init__(arguments, str, name, schema["description"])
                                async def run(self, args, cancellation_token):
                                    return await execute(**args.model_dump())
                            return ScopedTool()
                        tools.append(make_tool(role, name, schema))
                    prompt = (Path(__file__).parent / "prompts" / (role + ".txt")).read_text()
                    agents.append(AssistantAgent(role, model_client=model, tools=tools,
                        reflect_on_tool_use=True, max_tool_iterations=8,
                        system_message=prompt + " Завершуй словом DONE лише після відповіді на всі частини запиту."))
                team = SelectorGroupChat(agents, model_client=model,
                    selector_prompt="Обери роль для наступного кроку. analyst: CVE/EPSS/KEV, researcher: SLA/policy, remediation: ticket. Спершу факти, потім політики. Не завершуйте до виконання усіх частин. Ролі: {roles}. Учасники: {participants}. Історія: {history}. Відповідай лише назвою ролі.",
                    termination_condition=MaxMessageTermination(16) | TextMentionTermination("DONE"))
                if state.get("team"):
                    await team.load_state(state["team"])
                with span("autogen.mas", input={"query": query, "thread": args.thread}) as observation:
                    result = await asyncio.wait_for(team.run(task=query), 180)
                    observation.output = {"messages": [{"agent": message.source,
                        "type": message.type, "content": str(message.content)} for message in result.messages
                        if message.type != "ThoughtEvent"], "stop_reason": result.stop_reason}
                state = {"team": await team.save_state(), "query": query,
                         "result": output_guardrail(str(result))[0], "pending": bool(args.args_json)}
                state["metrics"] = {"latency_ms": int((time.monotonic() - started) * 1000),
                    "tokens": {"prompt": model.total_usage().prompt_tokens,
                               "completion": model.total_usage().completion_tokens},
                    "agents_used": sorted({message.source for message in result.messages if message.source != "user"}),
                    "tools_called": [call.name for message in result.messages
                        if message.type == "ToolCallRequestEvent" for call in message.content]}
                if args.args_json:
                    state["args"] = TicketInput(**json.loads(args.args_json)).model_dump()
                state["assessment"] = assess(query, state["metrics"]["tools_called"], state["result"])
        finally:
            await model.close()
    encoded = json.dumps(sanitize(state), ensure_ascii=False, indent=2, default=str)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(encoded)
    temporary.replace(path)
    store.save(args.thread, state)
    print(encoded)
    return {"thread": args.thread, "command": args.command, "pending": state.get("pending"),
            "result": state.get("result")}


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        flush()