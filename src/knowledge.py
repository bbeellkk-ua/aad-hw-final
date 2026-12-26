"""Персистентна база внутрішніх DevSecOps-знань у ChromaDB."""

from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, ConfigDict, Field, field_validator


DOCUMENTS = [
    "Критичні вразливості з CVSS 9.0–10.0 у production потрібно первинно оцінити протягом 4 годин. Якщо активна експлуатація підтверджена CISA KEV, інцидент одразу ескалюють черговому Security Incident Manager.",
    "SLA усунення для production: critical — 24 години, high — 7 календарних днів, medium — 30 днів, low — 90 днів. Власник сервісу може запросити risk acceptance лише до завершення відповідного SLA.",
    "EPSS вимірює ймовірність експлуатації в найближчі 30 днів, а не технічну тяжкість. EPSS понад 0.5 або percentile понад 0.95 підвищує пріоритет на один рівень після перевірки контексту активу.",
    "Відсутність CVE у CISA KEV не доводить, що її не експлуатують. Аналітик також перевіряє vendor advisory, доступність exploit-коду, exposure сервісу та захисні компенсуючі контролі.",
    "Перед оновленням production-залежності команда тестує patch у staging, запускає unit, integration та security regression tests і готує rollback. Emergency change дозволений для KEV, але потребує post-implementation review.",
    "Risk acceptance повинен містити business owner, обґрунтування, строк завершення, компенсуючі контролі та дату повторного перегляду. Без цих полів security team не погоджує виняток.",
    "Remediation ticket має містити CVE, уражений сервіс і версію, severity, KEV/EPSS-контекст, рекомендовану fixed version, owner та deadline. Посилання додають лише на перевірені OSV, NVD, CISA або vendor sources.",
    "Для internet-facing сервісів пріоритет вищий, ніж для ізольованих development-систем. Наявність WAF не замінює patching, якщо вразливий компонент залишається доступним через інший attack path.",
    "Якщо оновлення неможливе, тимчасові заходи можуть включати вимкнення вразливої функції, обмеження мережевого доступу, WAF rule та посилений monitoring. Тимчасовий контроль повинен мати власника і дату видалення.",
    "Після remediation команда повторно сканує точну deployed version і додає доказ до ticket. Ticket закривають лише після підтвердження, що вразлива версія відсутня на production assets.",
]


class KnowledgeSearchInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    query: str = Field(description="Запит про внутрішню політику triage, SLA або remediation")

    @field_validator("query")
    @classmethod
    def validate_query(cls, value: str) -> str:
        if len(value) < 3 or len(value) > 500:
            raise ValueError("Запит має містити від 3 до 500 символів")
        return value


class KnowledgeBase:
    """Ініціалізує Chroma лише під час першого пошуку."""

    def __init__(self, path: Path):
        self.path = path
        self._collection: Any = None

    def collection(self) -> Any:
        if self._collection is None:
            import chromadb

            client = chromadb.PersistentClient(path=str(self.path))
            self._collection = client.get_or_create_collection(
                "devsecops_knowledge", metadata={"hnsw:space": "cosine"}
            )
            self._collection.upsert(
                ids=[f"policy-{index:02d}" for index in range(1, len(DOCUMENTS) + 1)],
                documents=DOCUMENTS,
                metadatas=[{"domain": "devsecops", "language": "uk"} for _ in DOCUMENTS],
            )
        return self._collection

    def search(self, query: str) -> str:
        result = self.collection().query(query_texts=[query], n_results=3)
        documents = result.get("documents", [[]])[0]
        ids = result.get("ids", [[]])[0]
        return "\n---\n".join(f"[{doc_id}] {text}" for doc_id, text in zip(ids, documents))

    def as_tool(self) -> StructuredTool:
        return StructuredTool.from_function(
            func=self.search,
            name="search_knowledge",
            description=(
                "Шукає внутрішні DevSecOps-політики, SLA, triage та remediation у ChromaDB. "
                "Використовуй самостійно для організаційних правил і рекомендацій; не використовуй "
                "для актуальних CVE-фактів, KEV, EPSS або створення ticket."
            ),
            args_schema=KnowledgeSearchInput,
        )
