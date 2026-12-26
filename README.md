# DevSecOps MAS

Docker-стенд для дослідження вразливостей, пошуку навчальних DevSecOps-політик
і створення локального remediation ticket після погодження людиною.

## Реалізація

- **LangGraph:** structured supervisor, ReAct analyst, Agentic RAG researcher,
  planner/executor/replanner remediation, handoff та SQLite checkpoints.
- **AutoGen:** незалежна SelectorGroupChat MAS зі scoped MCP tools та SQLite team state.
- **MCP:** п’ять tools, два resources й один prompt через Streamable HTTP.
- **Захист:** input/output validation, role allowlists, persistent rate limiter,
  budgets/timeouts, HITL approve/edit/reject, transactional approval та audit.
- **Langfuse:** санітизовані agent/tool/CLI traces, pauses і errors.

## Запуск

Потрібні Docker Compose v2 та локальний `.env`. Задайте випадковий
`MCP_ACTION_KEY`; для live LLM — `OPENAI_API_KEY`, за потреби `OPENAI_MODEL`
і `OPENAI_BASE_URL`. Команди виконуються з кореня проєкту.

```bash
docker compose up -d --build mcp
docker compose --profile test run --build --rm tests
docker compose --profile operator run --build --rm operator start --thread demo-1 --query 'Досліди CVE-2021-44228'
```

Для фактичних vulnerability API та live LangGraph:

```bash
MCP_DATA_MODE=live docker compose up -d --build mcp
docker compose --profile operator run --rm operator start --mode live --thread live-1 --query 'Досліди CVE-2021-44228 та визнач SLA'
```

Обидва Compose-файли задають `name: aad-final`: CLI, MCP та Langfuse
використовують одну мережу й стабільні volumes без CLI-прапорця імені проєкту.
Demo fixtures і навчальні політики не призначені для реальних security-рішень.

## Перевірки та результати

- 49 автоматичних тестів: MCP, MAS, ReAct, HITL, persistence та security.
- Контейнерні acceptance-перевірки AutoGen resume/approval і Langfuse persistence.
- Screenshots і API readback дерева traces: `artifacts/screenshots/`.
- Чотири prompt-варіанти, 72 live LLM прогони на незмінних MCP snapshots:
  `artifacts/prompt-study-multi/`.

Підсумки та межі оцінювання наведено у звіті. Автоматичне завершення сценарію
не прирівнюється до повної семантичної правильності відповіді.

## Структура

- `src/` — MCP, дві MAS, security, prompts і сценарні runners.
- `test/` — автоматичні тести.
- `docs/` — архітектура, запуск, результати та security analysis.
- `artifacts/` — результати прогонів, usage, traces і screenshots.

## Документація

- [Архітектура](docs/architecture.md)
- [Запуск і перевірка сценаріїв](docs/testing.md)
- [Langfuse](docs/observability.md)
- [Приймальні перевірки та докази](docs/acceptance.md)
- [Підсумковий звіт](docs/report.md)
- [Порівняння prompts](docs/prompt-study.md)
- [Каталог сценаріїв](docs/scenarios.md)
- [Матриця безпеки](docs/security-matrix.md)
