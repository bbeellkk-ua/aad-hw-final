"""Часткові відповіді не зараховуються як повний успіх."""

from evaluation import assess
from observability import sanitize


def test_wrong_tools():
    assert assess("Отримай EPSS CVE-2021-44228", ["search_knowledge"], "готово")["status"] == "fail"


def test_partial():
    assert assess("Досліди CVE-2021-44228", ["get_vulnerability_details"], "content заблоковано")["status"] == "partial"


def test_status_not_secret():
    assert sanitize({"pending_approval": False, "approval_id": "secret-id"}) == {
        "pending_approval": False, "approval_id": "[SECRET_REDACTED]"}