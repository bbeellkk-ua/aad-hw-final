"""Довірений CLI: start/state та людські approve/reject/edit."""

import argparse
import asyncio
import json
import os
from pathlib import Path

from langgraph.types import Command
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
import aiosqlite
from mas_langgraph import MAS
from security.approval import ApprovalStore
from tools_legacy import TicketInput
from observability import flush, traced, span, sanitize
from trajectory_logger import TrajectoryLogger
from guardrails import input_guardrail
from mas_langgraph import LIMITER
from security.limits import PersistentRateLimiter


@traced("langgraph.cli")
async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["start", "state", "approve", "reject", "edit"])
    parser.add_argument("--thread", required=True)
    parser.add_argument("--query", default="")
    parser.add_argument("--mode", choices=["demo", "live"], default="demo")
    parser.add_argument("--args-json")
    args = parser.parse_args()
    allowed, reason = PersistentRateLimiter(os.getenv("LIMIT_DB", "runtime/limits.db")).check(args.thread)
    if not allowed:
        raise ValueError(reason)
    path = Path(os.getenv("GRAPH_DB", "runtime/agent_state.db"))
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = await aiosqlite.connect(path)
    mas = MAS(path, args.mode, AsyncSqliteSaver(connection))
    try:
        config = mas.config(args.thread)
        snapshot = await mas.app.aget_state(config)
        if args.command == "state":
            result = {"values": snapshot.values, "next": snapshot.next}
        elif args.command == "start":
            safe, cleaned = input_guardrail(args.query)
            allowed, reason = LIMITER.check(args.thread)
            if not safe or not allowed:
                raise ValueError(cleaned if not safe else reason)
            if snapshot.values:
                raise ValueError("Thread уже існує; використайте інший або resume")
            initial = {"query": cleaned, "mode": args.mode}
            if args.args_json:
                initial["args"] = TicketInput(**json.loads(args.args_json)).model_dump()
            with span("langgraph.session", input={"thread": args.thread, "command": args.command,
                                                   "initial": initial}) as observation:
                result = await mas.app.ainvoke(initial, config)
                observation.output = result
        else:
            if not any(task.interrupts for task in snapshot.tasks):
                raise ValueError("Thread не очікує approval")
            decision = {"action": args.command}
            if args.command != "reject":
                ticket = snapshot.values["args"]
                if args.command == "edit":
                    if not args.args_json:
                        raise ValueError("Edit потребує --args-json з повними аргументами")
                    ticket = json.loads(args.args_json)
                ticket = TicketInput(**ticket).model_dump()
                with span("hitl." + args.command, input={"thread": args.thread, "args": ticket}) as observation:
                    decision.update(args=ticket, approval_id=ApprovalStore(
                        Path(os.getenv("DOMAIN_DB", "runtime/domain.db"))).approve(ticket))
                    observation.output = {"approval_issued": True}
            with span("hitl.resume", input={"thread": args.thread, "decision": decision}) as observation:
                result = await mas.app.ainvoke(Command(resume=decision), config)
                observation.output = result
        encoded = json.dumps(sanitize(result), ensure_ascii=False, indent=2, default=str)
        target = Path(os.getenv("ARTIFACTS", "artifacts"))
        target.mkdir(parents=True, exist_ok=True)
        (target / "trajectory.json").write_text(encoded + "\n")
        logger = TrajectoryLogger(target / "trajectories", run_id=args.thread + "-" + args.command)
        for step in result.get("trajectory", []):
            logger.log_step(step.get("node", "agent"), "", step,
                            agent_name=step["agent_name"])
        logger.save()
        print(encoded)
        return {"thread": args.thread, "command": args.command, "result": result}
    finally:
        mas.close()
        await connection.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        flush()