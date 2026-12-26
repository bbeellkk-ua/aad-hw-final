# Приймальні перевірки

## Автоматичні тести

49 тестів проходять локально та в Docker. Набір охоплює MCP, MAS, ReAct,
сценарний grader, observability, security, persistent limits, SQLite і HITL.

```bash
docker compose --profile test run --build --rm tests
```

## Інтеграційні докази

| Перевірка | Артефакт |
|---|---|
| AutoGen resume зі збереженої team | `artifacts/autogen-resume.log` |
| AutoGen ticket після approve | `artifacts/autogen-approved.log` |
| SQLite team persistence | `artifacts/autogen-sqlite-state.log` |
| AutoGen EPSS strict pass | `artifacts/autogen-strict-01.log` |
| HITL reject без action execution | `artifacts/audit-reject.log` |
| Edit та span coverage | `artifacts/audit-span-coverage.json` |
| Langfuse agent/tool readback | `artifacts/observability-acceptance.json` |
| Backend restart persistence | `artifacts/observability-persistence.json` |
| Trace list/detail screenshots | `artifacts/screenshots/` |
| Санітизований payload readback | `artifacts/screenshots/payload-trace.json` |
| Чотири prompts, 72 live LLM прогони | `artifacts/prompt-study-multi/` |

Screenshots показують trace tree та payload; manifest зберігає URL trace без
credentials. Spans охоплюють nodes, agents, tools, CLI та рішення HITL.
GraphInterrupt позначається як pause, не execution error. Thought/reasoning,
PII та environment secrets маскуються.

## Сценарне оцінювання

Результати сценарного оцінювання: 18 demo-сценаріїв, 14 pass і 4 error.
Результати: `artifacts/eval_results.json`, `artifacts/eval_summary.json`.
Live приклади не є однаковим парним framework benchmark.
Prompt experiment описано в [prompt-study.md](prompt-study.md),
інтерпретацію — у [report.md](report.md).

Для нового live-прогону задайте credentials у `.env` та нові thread IDs:

```bash
MCP_DATA_MODE=live docker compose up -d --build mcp
EVAL_MODE=live docker compose --profile operator run --build --rm --entrypoint python operator src/evals.py
docker compose --profile autogen run --build --rm autogen start --thread acceptance-auto-1 --query 'Досліди CVE-2021-44228 та визнач SLA'
docker compose --profile autogen run --rm autogen resume --thread acceptance-auto-1 --query 'Уточни вимоги policy-07'
```

Eval runner перезаписує поточні eval-артефакти: збережіть попередні перед
повтором. Demo і live результати оцінюються окремо. 
