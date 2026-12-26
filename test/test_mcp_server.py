"""Асинхронні MCP-тести без LLM, зовнішньої мережі та embedding downloads."""

import json
from types import SimpleNamespace

import httpx
import pytest

from mcp_server import mcp
from security.approval import ApprovalStore
from mcp_server import create_remediation_ticket


async def call(name, args):
    """Прочитати JSON з текстового MCP-result."""
    result = await mcp.call_tool(name, args)
    blocks = result[0] if isinstance(result, tuple) else result
    return json.loads(blocks[0].text)


@pytest.mark.asyncio
async def test_registered_tools():
    assert {tool.name for tool in await mcp.list_tools()} == {
        "get_vulnerability_details", "check_cisa_kev", "get_epss_score",
        "search_knowledge", "create_remediation_ticket"}


@pytest.mark.asyncio
async def test_invalid_cve():
    assert not (await call("get_vulnerability_details", {"cve_id": "invalid"}))["ok"]


@pytest.mark.asyncio
@pytest.mark.parametrize("name,payload", [
    ("get_vulnerability_details", {"id": "CVE-2021-44228"}),
    ("check_cisa_kev", {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}),
    ("get_epss_score", {"data": [{"epss": "0.9"}]}),
])
async def test_external_tools(monkeypatch, name, payload):
    monkeypatch.setattr("tools_legacy.httpx.get", lambda url, **kwargs:
                        httpx.Response(200, json=payload, request=httpx.Request("GET", url)))
    result = await call(name, {"cve_id": "cve-2021-44228"})
    assert result["ok"] and result["data"]


@pytest.mark.asyncio
async def test_http_failure(monkeypatch):
    def fail(*args, **kwargs):
        raise httpx.ConnectError("Тестова недоступність")
    monkeypatch.setattr("tools_legacy.httpx.get", fail)
    assert not (await call("get_epss_score", {"cve_id": "CVE-2021-44228"}))["ok"]


@pytest.mark.asyncio
async def test_resources():
    assert {str(resource.uri) for resource in await mcp.list_resources()} == {
        "policy://triage", "policy://remediation"}
    contents = await mcp.read_resource("policy://triage")
    assert "Навчальні" in str(contents)


@pytest.mark.asyncio
async def test_prompts():
    assert [prompt.name for prompt in await mcp.list_prompts()] == ["remediation_report"]
    result = await mcp.get_prompt("remediation_report", {"cve_id": "CVE-2021-44228"})
    assert "CVE-2021-44228" in str(result.messages)


@pytest.mark.asyncio
async def test_knowledge_mock(monkeypatch):
    monkeypatch.setattr("mcp_server.KnowledgeBase.as_tool", lambda self:
                        SimpleNamespace(invoke=lambda args: "[policy-01] Навчальна політика"))
    result = await mcp.call_tool("search_knowledge", {"query": "Який SLA?"})
    blocks = result[0] if isinstance(result, tuple) else result
    assert "policy-01" in blocks[0].text


def test_approval_replay_and_tampering(tmp_path):
    store = ApprovalStore(tmp_path / "domain.db")
    args = {"cve_id": "CVE-2021-44228", "service": "payments"}
    approval = store.approve(args)
    with pytest.raises(PermissionError):
        store.execute(approval, {**args, "service": "other"})
    first = store.execute(approval, args)
    second = store.execute(approval, args)
    assert first["created"] and not second["created"]
    assert first["ticket_id"] == second["ticket_id"]


def test_expired_approval(tmp_path):
    store = ApprovalStore(tmp_path / "domain.db")
    approval = store.approve({}, ttl=-1)
    with pytest.raises(PermissionError):
        store.execute(approval, {})


def test_risky_tool_auth_and_approval(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_ACTION_KEY", "test-key")
    monkeypatch.setenv("DOMAIN_DB", str(tmp_path / "domain.db"))
    args = {"cve_id": "CVE-2021-44228", "service": "payments", "priority": "high",
            "owner": "platform", "deadline": "2027-01-01"}
    headers = {}
    ctx = SimpleNamespace(request_context=SimpleNamespace(request=SimpleNamespace(headers=headers)))
    assert not json.loads(create_remediation_ticket(**args, ctx=ctx))["ok"]
    headers["authorization"] = "Bearer test-key"
    assert not json.loads(create_remediation_ticket(**args, ctx=ctx))["ok"]
    headers["x-approval-id"] = ApprovalStore(tmp_path / "domain.db").approve(args)
    assert json.loads(create_remediation_ticket(**args, ctx=ctx))["created"]