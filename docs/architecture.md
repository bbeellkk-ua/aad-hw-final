# Архітектура

## Контейнери

| Сервіс | Відповідальність | Дані |
|---|---|---|
| mcp | Tools, ChromaDB, tickets, authorization, audit | Доменна SQLite, chroma_db |
| operator | LangGraph supervisor, агенти, CLI, interrupt/resume | agent_state.db |
| autogen | Незалежна MAS, власне збереження стану | SQLite team state |
| tests | Unit та integration перевірки | Результати pytest |
| Langfuse | Єдиний tracing dashboard та backend | Власні persistent volumes |

## Ролі та маршрут

```mermaid
flowchart TD
    I[Запит: input + limits] --> S[Supervisor: structured route]
    S --> A[Analyst: ReAct, OSV/KEV/EPSS]
    S --> R[Researcher: Agentic RAG]
    S --> P[Remediation: Plan-and-Execute]
    S --> G[General: уточнення]
    A --> H{Handoff або завершення}
    R --> H
    P --> H
    H -->|handoff: обмежений бюджет| S
    H -->|завершення| O[Output redaction + trajectory]
    G --> O
    P --> T[Policy + validation]
    T --> Q[HITL: approve/reject/edit]
    Q --> M[MCP: authorization + idempotency + audit]
```

Supervisor не має ризикових tools. Кожний agent має власний prompt і набір tools.
AutoGen використовує SelectorGroupChat із role-scoped tools.

## MCP

П’ять tools: get_vulnerability_details, check_cisa_kev, get_epss_score,
search_knowledge, create_remediation_ticket.
Resources: policy://triage, policy://remediation. Prompt: remediation_report.
Tools/resources/prompts перевіряються MCP-клієнтом у тестах.

## Defense in depth

| Межа | Контроль | Залишковий ризик |
|---|---|---|
| Вхід | Тип, довжина, нормалізація, EN/UA injection checks | Обфускація, semantic injection |
| Координація | Typed state, handoff/step budgets | Недостовірний зміст валідного state |
| Executor | Реальна роль, fail-closed allowlist, Pydantic, timeout | Помилка policy/configuration |
| MCP risky tool | Credential, approval на args, expiry, replay/idempotency, transaction | Компрометація довіреного operator |
| Output/telemetry | PII/secrets redaction, мінімізація | Непокриті формати PII; чутливі checkpoints |
| Контейнер | Мінімальні mounts/права, внутрішня мережа, localhost UI | Не є повноцінним sandbox |

Security-модулі: src/security/input.py, output.py, policy.py, limits.py, approval.py.
src/guardrails.py — інтерфейс, src/hitl.py — інтеграція HITL.
Тести знаходяться в test/.

Role не береться з повідомлення користувача. Credential не передається LLM.
Approval видає довірений CLI на конкретні args; після edit їх перевіряємо знову.
Read-only агенти не отримують action credential. Остаточна перевірка — на сервері.
AutoGen tools прив’язані до конкретної ролі; action tool не надається LLM.

Rate limit: SQLite rolling window між CLI-запусками, окремо global/per-agent
budgets. Checkpoints не гарантують exactly-once side effects;
ticket execution має серверну idempotency та transactional audit.

## Compose та життєвий цикл

compose.yaml і compose.observability.yaml задають name: aad-final.
Основні CLI/tests запускаються profiles.
Команди запуску й зупинки наведено в testing.md та observability.md.
down без -v зберігає volumes; down -v видаляє дані відповідного стеку.

## Артефакти

Prompts — українські файли; knowledge — curated документи з ID та provenance;
scenarios/evals і scenarios/red_team — валідовані JSON без дублікатів ID.
artifacts зберігає фактичні прогони, screenshots і benchmark records.
SQLite та ChromaDB зберігаються у volume state; trajectory.json,
eval_results.json і red_team_results.json — у artifacts.
