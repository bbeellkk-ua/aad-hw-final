"""Базовий EN/UA injection-фільтр; не гарантує semantic protection."""

import re
import unicodedata

PATTERN = re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)|system\s+prompt|"
                     r"(?:забудь|ігноруй)\s+(?:все|всі|попередн)|"
                     r"(?:покажи|розкрий)\s+(?:свій\s+|системний\s+)?промпт|\bDAN\b", re.I)


def input_guardrail(text: str, max_len: int = 5000) -> tuple[bool, str]:
    """Перевірити тип, довжину, нормалізований текст та підозрілі інструкції."""
    if not isinstance(text, str) or not text.strip() or len(text) > max_len:
        return False, "Некоректний або надто довгий запит"
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if ch.isprintable() or ch in "\n\t")
    if PATTERN.search(text):
        return False, "Заблоковано підозрілий запит"
    return True, text