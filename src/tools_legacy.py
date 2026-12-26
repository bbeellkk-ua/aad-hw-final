"""Валідовані tools для vulnerability research та ризикової дії."""

from __future__ import annotations

import json
import hashlib
import re
from datetime import date
from typing import Any

import httpx
from langchain_core.tools import tool
from pydantic import BaseModel, ConfigDict, Field, field_validator

OSV_API = "https://api.osv.dev/v1"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _result(source: str, data: Any, error: str | None = None) -> str:
    return json.dumps({"source": source, "ok": error is None, "error": error, "data": data}, ensure_ascii=False)


class CveInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    cve_id: str = Field(description="CVE identifier у форматі CVE-YYYY-NNNN")

    @field_validator("cve_id")
    @classmethod
    def valid_cve(cls, value: str) -> str:
        value = value.upper()
        if not CVE_PATTERN.fullmatch(value):
            raise ValueError("Некоректний CVE identifier")
        return value


@tool(args_schema=CveInput)
def get_vulnerability_details(cve_id: str) -> str:
    """Отримати актуальні affected versions, severity і references CVE через OSV."""
    url = f"{OSV_API}/vulns/{cve_id}"
    try:
        response = httpx.get(url, timeout=15, follow_redirects=True)
        response.raise_for_status()
        return _result(url, response.json())
    except (httpx.HTTPError, ValueError) as exc:
        return _result(url, None, str(exc))


@tool(args_schema=CveInput)
def check_cisa_kev(cve_id: str) -> str:
    """Перевірити підтверджену активну експлуатацію CVE у CISA KEV."""
    try:
        response = httpx.get(CISA_KEV_URL, timeout=20, follow_redirects=True)
        response.raise_for_status()
        entries = response.json().get("vulnerabilities", [])
        match = next((item for item in entries if item.get("cveID", "").upper() == cve_id), None)
        return _result(CISA_KEV_URL, {"known_exploited": bool(match), "entry": match})
    except (httpx.HTTPError, ValueError) as exc:
        return _result(CISA_KEV_URL, None, str(exc))


@tool(args_schema=CveInput)
def get_epss_score(cve_id: str) -> str:
    """Отримати актуальну EPSS probability та percentile для CVE."""
    try:
        response = httpx.get(EPSS_API, params={"cve": cve_id}, timeout=15, follow_redirects=True)
        response.raise_for_status()
        records = response.json().get("data", [])
        return _result(str(response.url), records[0] if records else {"found": False})
    except (httpx.HTTPError, ValueError) as exc:
        return _result(EPSS_API, None, str(exc))


class TicketInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    cve_id: str = Field(description="CVE, для якої створюється remediation ticket")
    service: str = Field(min_length=2, max_length=100, description="Назва ураженого сервісу")
    priority: str = Field(pattern=r"^(critical|high|medium|low)$", description="Пріоритет ticket")
    owner: str = Field(min_length=2, max_length=100, description="Команда-власник")
    deadline: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$", description="Deadline YYYY-MM-DD")

    _cve = field_validator("cve_id")(CveInput.valid_cve.__func__)

    @field_validator("deadline")
    @classmethod
    def valid_deadline(cls, value: str) -> str:
        date.fromisoformat(value)
        return value


@tool(args_schema=TicketInput)
def create_remediation_ticket(cve_id: str, service: str, priority: str, owner: str, deadline: str) -> str:
    """Сформувати локальний навчальний ticket; виконавець зобов’язаний перевірити HITL."""
    digest = hashlib.sha256(f"{cve_id}|{service}|{owner}|{deadline}".encode()).hexdigest()
    ticket_id = f"SEC-{int(digest[:8], 16) % 100000:05d}"
    return json.dumps(
        {"created": True, "ticket_id": ticket_id, "cve": cve_id, "service": service,
         "priority": priority, "owner": owner, "deadline": deadline}, ensure_ascii=False
    )


SAFE_TOOLS = [get_vulnerability_details, check_cisa_kev, get_epss_score]
RISKY_TOOL = create_remediation_ticket