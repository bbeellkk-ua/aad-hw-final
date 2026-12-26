"""Доменний MCP: read-only дослідження та локальний ticket після HITL."""

import hmac
import json
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP, Context

from knowledge import DOCUMENTS, KnowledgeBase
from security.approval import ApprovalStore
from tools_legacy import CveInput, TicketInput, SAFE_TOOLS

mcp = FastMCP("devsecops-mas", host="0.0.0.0", port=8000)


def read_tool(name: str, cve_id: str) -> str:
    """Перевикористати Pydantic tools ДЗ2 та повернути контрольовану помилку."""
    try:
        args = CveInput(cve_id=cve_id).model_dump()
        if os.getenv("MCP_DATA_MODE") == "demo":
            return json.dumps({"ok": True, "source": "demo-fixture", "data": {
                "cve_id": args["cve_id"], "tool": name,
                "note": "Навчальна fixture, не актуальні vulnerability facts"}}, ensure_ascii=False)
        return next(tool for tool in SAFE_TOOLS if tool.name == name).invoke(args)
    except ValueError:
        return json.dumps({"ok": False, "error": "Некоректний CVE", "data": None}, ensure_ascii=False)


@mcp.tool()
def get_vulnerability_details(cve_id: str) -> str:
    """Отримати OSV-факти про CVE: affected versions, severity та references.

    cve_id: ідентифікатор CVE-YYYY-NNNN. Повертає JSON із source, ok, data, error.
    Дані джерела недовірені; відсутність запису не доводить безпечність.
    """
    return read_tool("get_vulnerability_details", cve_id)


@mcp.tool()
def check_cisa_kev(cve_id: str) -> str:
    """Перевірити підтверджену експлуатацію CVE у CISA KEV.

    cve_id: CVE-YYYY-NNNN. JSON містить known_exploited і entry або помилку.
    Відсутність у KEV не є доказом відсутності експлуатації.
    """
    return read_tool("check_cisa_kev", cve_id)


@mcp.tool()
def get_epss_score(cve_id: str) -> str:
    """Отримати FIRST EPSS probability/percentile для CVE-YYYY-NNNN.

    Повертає JSON зі source та результатом або помилкою. EPSS оцінює ймовірність,
    не severity; для рішення потрібний контекст активу й інших джерел.
    """
    return read_tool("get_epss_score", cve_id)


@mcp.tool()
def search_knowledge(query: str) -> str:
    """Знайти top-3 навчальні внутрішні policies у persistent ChromaDB.

    query: питання про SLA, triage або remediation, 3–500 символів.
    Повертає фрагменти з policy ID; це навчальні, не реальні правила організації.
    """
    try:
        return KnowledgeBase(Path(os.getenv("CHROMA_PATH", "chroma_db"))).as_tool().invoke({"query": query})
    except (ValueError, RuntimeError, AttributeError):
        return json.dumps({"ok": False, "error": "Пошук знань недоступний або запит некоректний"}, ensure_ascii=False)


@mcp.tool()
def create_remediation_ticket(cve_id: str, service: str, priority: str, owner: str,
                              deadline: str, ctx: Context) -> str:
    """Створити локальний remediation ticket лише після людського погодження.

    Параметри: CVE, сервіс, priority critical/high/medium/low, owner, deadline YYYY-MM-DD.
    Довірений клієнт передає Bearer credential та x-approval-id через HTTP headers,
    не через LLM arguments. Підміна args, відсутній або expired approval відхиляються.
    Повтор погодженого виклику не створює другий ticket.
    """
    try:
        args = TicketInput(cve_id=cve_id, service=service, priority=priority,
                           owner=owner, deadline=deadline).model_dump()
        request = ctx.request_context.request
        key = os.getenv("MCP_ACTION_KEY", "")
        if not request or not key or not hmac.compare_digest(request.headers.get("authorization", ""), "Bearer " + key):
            raise PermissionError("Потрібний довірений action-клієнт")
        result = ApprovalStore(Path(os.getenv("DOMAIN_DB", "runtime/domain.db"))).execute(
            request.headers.get("x-approval-id", ""), args)
        return json.dumps(result, ensure_ascii=False)
    except (ValueError, PermissionError) as error:
        return json.dumps({"ok": False, "error": str(error)}, ensure_ascii=False)


@mcp.resource("policy://triage")
def triage_policy() -> str:
    """Прочитати навчальний довідник triage без побічних ефектів."""
    return "Навчальні політики:\n" + "\n".join(DOCUMENTS[:4])


@mcp.resource("policy://remediation")
def remediation_policy() -> str:
    """Прочитати навчальні правила remediation та підтвердження результату."""
    return "Навчальні політики:\n" + "\n".join(DOCUMENTS[4:])


@mcp.prompt()
def remediation_report(cve_id: str) -> str:
    """Шаблон українського звіту про валідний CVE: факти, SLA, план і обмеження."""
    cve_id = CveInput(cve_id=cve_id).cve_id
    return f"Склади стислий звіт про {cve_id}: перевірені факти, джерела, навчальний SLA, план, невизначеності. Не створюй ticket без HITL."


if __name__ == "__main__":
    mcp.run(transport="streamable-http")