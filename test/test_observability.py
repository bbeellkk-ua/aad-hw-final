"""Payload sanitization без експорту credentials або PII."""

from observability import sanitize, span, traced
from contextlib import contextmanager
import pytest


def test_structured_mask(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sensitive-example-key")
    value = sanitize({"query": "email a@example.com sensitive-example-key",
                      "nested": [{"authorization": "Bearer abc", "count": 2}]})
    assert value["nested"][0] == {"authorization": "[SECRET_REDACTED]", "count": 2}
    assert "a@example.com" not in value["query"]
    assert "sensitive-example-key" not in value["query"]


def test_disabled_span(monkeypatch):
    monkeypatch.setenv("LANGFUSE_TRACING", "false")
    monkeypatch.setattr("observability._client", None)
    with span("test", input={"query": "CVE"}) as payload:
        payload.output = {"answer": "ok"}
    assert payload.output["answer"] == "ok"


@pytest.mark.asyncio
async def test_sync_async_and_error_tracing(monkeypatch):
    events = []
    @contextmanager
    def capture(name, kind="agent", input=None):
        from observability import Payload
        payload = Payload()
        try:
            yield payload
        finally:
            events.append((name, sanitize(input), payload.output))
    monkeypatch.setattr("observability.span", capture)
    @traced("sync")
    def sync(approval):
        return "done"
    @traced("async")
    async def asynchronous():
        return {"completed": True}
    @traced("error")
    def failing():
        raise ValueError("private")
    assert sync("private-id") == "done"
    assert (await asynchronous())["completed"]
    with pytest.raises(ValueError):
        failing()
    assert [item[0] for item in events] == ["sync", "async", "error"]
    assert events[0][1]["approval"] == "[SECRET_REDACTED]"


@pytest.mark.parametrize("paused", [True, False])
def test_sdk_error_and_pause_payload(monkeypatch, paused):
    from langgraph.errors import GraphInterrupt
    updates = []
    class Observation:
        def update(self, **kwargs):
            updates.append(kwargs)
    class Client:
        @contextmanager
        def start_as_current_observation(self, **kwargs):
            assert kwargs["input"]["api_key"] == "[SECRET_REDACTED]"
            yield Observation()
    monkeypatch.setattr("observability.client", lambda: Client())
    error = GraphInterrupt() if paused else ValueError("private-data")
    with pytest.raises(type(error)):
        with span("gate", input={"api_key": "private"}):
            raise error
    assert updates[-1]["level"] == ("DEFAULT" if paused else "ERROR")
    assert "private-data" not in str(updates)