# Prompts та сценарний каталог

Prompts у src/prompts мають однакову структуру: роль, мета, алгоритм,
формат відповіді, межі безпеки та приклади. Числові vulnerability facts і SLA
не закодовані як відповіді: агент отримує їх через tools/RAG із provenance.
Runtime HITL/permissions/budgets залишаються authoritative, не лише prompt rules.

18 JSON-сценаріїв знаходяться у src/scenarios/evals.
Категорії: baseline, facts, policy, handoff, clarification, general.
Додано іншу CVE, вузькі KEV/EPSS запити, різні SLA severity,
staging/rollback, risk acceptance, escalation, closure та missing args.

Runner експортує eval_results.json і eval_summary.json: кількість
pass/partial/fail/error, median latency, tool calls та зріз за категоріями.
Сценарії — одиничні прогони; статистика не є confidence interval або benchmark.
expected_behavior — текст для reviewer; автоматичний grader перевіряє
expected_agents, completion, required tools і частковість за markers.
Semantic correctness кожного policy-висновку потребує окремого reviewer.

Результати demo-оцінювання: 14 pass, 4 error із 18 сценаріїв.
Live LLM prompt experiment має окремі результати й незмінні MCP snapshots,
тому не підміняє цей end-to-end eval. Fixture mode не доводить актуальності
vulnerability facts. Команди: testing.md; результати: report.md.
