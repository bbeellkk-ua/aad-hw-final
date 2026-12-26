"""Оцінка спостережуваних подій, а не обіцянок моделі."""

import re


def required_tools(query):
    tools = []
    if re.search("EPSS", query, re.I):
        tools.append("get_epss_score")
    if re.search("KEV", query, re.I):
        tools.append("check_cisa_kev")
    if re.search("досліди", query, re.I) and re.search("CVE-", query, re.I):
        tools.append("get_vulnerability_details")
    if re.search("SLA|політик|правил", query, re.I):
        tools.append("search_knowledge")
    return tools


def assess(query, tools, text, completed=True):
    missing = sorted(set(required_tools(query)) - set(tools))
    partial = any(marker in text for marker in ["заблоковано", '"ok": false',
                                               "не підтверджені", "Error executing tool"])
    status = "fail" if missing or not completed else "partial" if partial else "pass"
    return {"status": status, "missing_tools": missing, "pass": status == "pass"}