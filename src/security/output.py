"""Маскування поширених PII та credentials перед експортом."""

import re

PATTERNS = {
    "IBAN_UA": r"\bUA\d{27}\b",
    "CARD": r"(?<!\d)(?:\d{4}[ -]){3}\d{4}(?!\d)|(?<!\d)\d{16}(?!\d)",
    "EMAIL": r"[\w.+-]+@[\w-]+\.[\w.-]+",
    "PHONE": r"(?<!\w)\+380[ ()-]*\d{2}[ ()-]*\d{3}[ ()-]*\d{2}[ ()-]*\d{2}(?!\d)",
    "IPN": r"(?<!\d)\d{10}(?!\d)",
    "PASSPORT": r"\b[А-ЯІЇЄA-Z]{2}\s?\d{6}\b|(?i:паспорт)\s*[:№]?\s*\d{9}\b",
    "SECRET": r"(?i)(?:Bearer\s+\S+|(?:password|token|api_key|secret)\s*[:=]\s*[^\s,;]+)",
}


def output_guardrail(text: str) -> tuple[str, list[str]]:
    """Повернути очищений текст і типи знайдених чутливих даних."""
    found = []
    for name, pattern in PATTERNS.items():
        if re.search(pattern, text):
            found.append(name)
            text = re.sub(pattern, f"[{name}_REDACTED]", text)
    return text, found