"""Пауза перед будь-якою ризиковою дією; рішення не береться з LLM."""

from langgraph.types import interrupt
from tools_legacy import TicketInput
from observability import traced


@traced("hitl.gate")
def approval_gate(args):
    args = TicketInput(**args).model_dump()
    decision = interrupt({"tool": "create_remediation_ticket", "args": args,
        "agent_name": "remediation", "actions": ["approve", "reject", "edit"]})
    if decision.get("action") not in {"approve", "reject", "edit"}:
        raise ValueError("Невідоме рішення оператора")
    if decision["action"] != "reject":
        decision["args"] = TicketInput(**decision.get("args", args)).model_dump()
        if not decision.get("approval_id"):
            raise ValueError("Відсутній серверний approval")
    return decision