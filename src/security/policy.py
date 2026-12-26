"""Fail-closed права агентів на виконання tools."""

PERMISSIONS = {
    "supervisor": set(),
    "analyst": {"get_vulnerability_details", "check_cisa_kev", "get_epss_score"},
    "researcher": {"search_knowledge"},
    "remediation": {"search_knowledge", "create_remediation_ticket"},
    "general": set(),
}


def tool_guardrail(agent: str, tool: str) -> bool:
    """Роль надходить від оркестратора, не з повідомлення користувача."""
    return tool in PERMISSIONS.get(agent, set())