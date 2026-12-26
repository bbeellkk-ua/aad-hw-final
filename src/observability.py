"""Єдиний Langfuse backend із санітизованими агентними spans."""

import os
import re
import inspect
from functools import wraps
from contextlib import contextmanager

from security.output import output_guardrail

_client = None


def sanitize(data):
    """Зберегти структуру payload, вилучаючи PII та credentials."""
    if isinstance(data, dict):
        return {str(key): "[SECRET_REDACTED]" if re.search(
            r"password|secret|authorization|api.?key|^approval$|approval.?id|access.?token|reasoning|thought", str(key), re.I)
            else sanitize(value) for key, value in data.items()}
    if isinstance(data, (list, tuple)):
        return [sanitize(value) for value in data]
    if isinstance(data, str):
        text = data
        for key, value in os.environ.items():
            if re.search(r"SECRET|PASSWORD|API_KEY|ACTION_KEY", key) and len(value) >= 8:
                text = text.replace(value, "[SECRET_REDACTED]")
        return output_guardrail(text)[0][:20000]
    if data is None or isinstance(data, (bool, int, float)):
        return data
    return sanitize(str(data))


class Payload:
    def __init__(self):
        self.output = None


def client():
    global _client
    if _client is None and os.getenv("LANGFUSE_TRACING", "false") == "true":
        from langfuse import Langfuse
        _client = Langfuse(base_url=os.getenv("LANGFUSE_BASE_URL", "http://localhost:3000"),
            public_key=os.environ["LANGFUSE_PUBLIC_KEY"], secret_key=os.environ["LANGFUSE_SECRET_KEY"],
            mask=sanitize)
    return _client


@contextmanager
def span(name, kind="agent", input=None):
    tracing = client()
    payload = Payload()
    if tracing:
        with tracing.start_as_current_observation(name=name, as_type=kind,
                                                  input=sanitize(input)) as observation:
            try:
                yield payload
            except BaseException as exc:
                paused = type(exc).__name__ in {"GraphInterrupt", "NodeInterrupt"}
                observation.update(level="DEFAULT" if paused else "ERROR",
                    status_message="awaiting_approval" if paused else type(exc).__name__,
                    output={"status": "paused" if paused else "error", "type": type(exc).__name__})
                raise
            else:
                observation.update(output=sanitize(payload.output))
    else:
        yield payload


def traced(name, kind="agent"):
    """Однакова інструментація sync/async вузлів, включно з failures."""
    def decorate(function):
        def inputs(args, kwargs):
            values = dict(inspect.signature(function).bind_partial(*args, **kwargs).arguments)
            values.pop("self", None)
            return values

        if inspect.iscoroutinefunction(function):
            @wraps(function)
            async def asynchronous(*args, **kwargs):
                with span(name, kind, input=inputs(args, kwargs)) as observation:
                    result = await function(*args, **kwargs)
                    observation.output = result
                    return result
            return asynchronous
        @wraps(function)
        def synchronous(*args, **kwargs):
            with span(name, kind, input=inputs(args, kwargs)) as observation:
                result = function(*args, **kwargs)
                observation.output = result
                return result
        return synchronous
    return decorate


def flush():
    if _client:
        _client.flush()