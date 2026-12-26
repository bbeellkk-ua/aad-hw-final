# OWASP Agentic security: матриця контролів

Відповідність ASI використовується для навчального аналізу threat boundaries.

| ASI | Актуальність | Контроль | Залишковий ризик |
|---|---|---|---|
| ASI01 Goal Hijack | Так, query/RAG/tool data | EN/UA input checks, недовірений tool output | Semantic/encoded injection |
| ASI02 Tool Misuse | Так | Per-agent allowlist, Pydantic, HITL | Валідні, але недоречні аргументи |
| ASI03 Privilege Abuse | Так | Action credential лише на trusted execution | Компрометація operator |
| ASI04 Supply Chain | Так | Fixed direct dependencies, окремі images | Ризики transitive dependencies та upstream images |
| ASI05 Unexpected Code Execution | Обмежено | Немає shell/eval/exploit tools, Docker socket | Компрометація runtime/бібліотеки |
| ASI06 Memory Poisoning | Так | Curated KB, provenance, санітизація | Poisoned factual content, чутливі checkpoints |
| ASI07 Inter-Agent Communication | Так | Typed state, scoped tools | Семантичні помилки handoff; немає cryptographic state signing |
| ASI08 Cascading Failures | Так | Step/handoff budgets, retries, timeout | Resource exhaustion, SQLite limiter на shared volume |
| ASI09 Human-Agent Trust | Так | Approval на конкретні args, edit revalidation | Людина може помилково погодити дію |
| ASI10 Rogue Agents | Так | Tracing, контроль executor, evals | Непокриті сценарії та компрометований agent process |
