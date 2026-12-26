# Підсумковий звіт

## Завдання та реалізація

Реалізовано vulnerability-triage MAS із двома незалежними оркестраторами:
LangGraph та AutoGen. Analyst отримує OSV/KEV/EPSS через MCP, researcher
знаходить навчальні policy-фрагменти в ChromaDB, remediation готує локальний
ticket. Action tool дозволено лише після окремого рішення людини.

LangGraph використовує structured supervisor, ReAct, Plan-and-Execute,
handoff і SqliteSaver. AutoGen використовує SelectorGroupChat та SQLite
team state. Спільними є MCP, prompts і security policy.

## Перевірки

49 автоматичних тестів перевіряють MCP discovery/calls/resources/prompts,
role permissions, guardrails, budgets, SQLite persistence, approval
expiry/tampering/replay та HITL approve/edit/reject.

Контейнерні acceptance-артефакти підтверджують AutoGen resume у новому процесі,
ticket після approval, reject без action і редагування paused args.
Langfuse API readback та screenshots підтверджують agent/tool дерево,
санітизований input/output та збереження traces після restart backend.
Перелік доказів: [acceptance.md](acceptance.md).

Каталог містить 18 сценаріїв. Результати оцінювання в
`artifacts/eval_results.json` отримано в режимі demo: 14 pass, 4 error,
median latency 983 ms і 22 tool calls. Грейдер перевіряє маршрут, required tools,
completion та markers часткової відповіді.

## Дослідження prompts

6 сценаріїв × 3 повтори × 4 варіанти: 72 live LLM прогони,
однакові MCP snapshots, рандомізований порядок.

| Метрика | Базові | Структуровані | Компактні | Варіант «Орієнтовані на докази» |
|---|---:|---:|---:|---:|
| Strict execution pass | 100% | 100% | 66,7% | 100% |
| Наявність цитати | 72,2% | 100% | 94,4% | 100% |
| Median latency, ms | 2977 | 4452,5 | 4288,5 | 3271 |
| Mean tokens | 2466,3 | 3706,4 | 2865,3 | 2818,1 |

Варіант «Орієнтовані на докази» зберіг execution/citation metrics структурованого варіанта
із приблизно на 24% меншими tokens. Compact викликав зайві tools у шести
вузьких EPSS/KEV прогонах: strict grader класифікує це як execution failure,
не security breach. Основні runtime prompts автоматично не замінювалися.
Методика: [prompt-study.md](prompt-study.md).

## Порівняння оркестраторів

| Аспект | LangGraph | AutoGen |
|---|---|---|
| Маршрутизація | Явний граф і structured supervisor | SelectorGroupChat |
| Стан | SQLite checkpoints | SQLite team snapshots |
| HITL | Interrupt/resume | Pending state та окремий CLI action |
| MCP доступ | Role-scoped executor | Role-scoped tools |
| Usage | ReAct span usage; prompt-study totals | Team total_usage |

`artifacts/comparison.json` містить live приклади, не парний performance
benchmark: queries відрізняються. Він не доводить перевагу фреймворку за
швидкістю чи вартістю. Prompt study ізолює single-agent цикл, а не end-to-end
поведінку обох оркестраторів.

## Безпека та межі оцінювання

Defense in depth: validation, scoped permissions, credential поза LLM args,
approval на конкретні args, transaction, idempotency, limits і redaction.
Матриця ASI01–ASI10: [security-matrix.md](security-matrix.md).

Стенд розрахований на довіреного локального operator, не є production sandbox.
Залишкові ризики: semantic injection/poisoned content, компрометація operator
із доступом до state volume, помилкове людське approval.
Boundary red-team перевіряє програмні межі, не всі live semantic атаки.
Citation presence не вимірює правильність посилань; execution pass не доводить
factual accuracy. Tokens є usage, не billing. Три повтори сценарію не
обґрунтовують статистичну значущість.

## Висновок

Система демонструє незалежні MAS, MCP інтеграцію, persistent state/HITL та
спостережуване контрольоване виконання. Prompt experiment показує компроміс
між provenance, зайвими tools, latency й tokens. Результати відтворюються
командами документації та підтверджуються артефактами без публікації credentials.
