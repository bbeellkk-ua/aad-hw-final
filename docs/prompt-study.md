# Вплив структурованих prompts: контрольоване A/B

## Порівняння чотирьох варіантів

72 live-прогони: 6 сценаріїв × 3 повтори × 4 варіанти.
Результати збережено в artifacts/prompt-study-multi.
Використано незмінні MCP snapshots із artifacts/prompt-study. Варіанти compact
і evidence знаходяться в src/prompts/variants; baseline/structured збережено у prompts.json.

| Метрика | Базові | Структуровані | Компактні | Орієнтовані на докази |
|---|---:|---:|---:|---:|
| Strict execution pass | 100% | 100% | 66,7% | 100% |
| Наявність цитати | 72,2% | 100% | 94,4% | 100% |
| Required-tool coverage | 100% | 100% | 100% | 100% |
| Median latency, ms | 2977 | 4452,5 | 4288,5 | 3271 |
| Mean tokens | 2466,3 | 3706,4 | 2865,3 | 2818,1 |

Варіант «Орієнтовані на докази» у цьому наборі зберіг 100% citation/execution metrics, використав
приблизно на 24% менше tokens і мав на 26,5% нижчу median latency за структурований варіант.
Це кандидат для подальшої перевірк.

Compact мав усі required tools, але в шести вузьких EPSS/KEV прогонах викликав
також незапитані tools. Strict grader рахує їх як unexpected_tool_or_args.
Вони отримували контрольовану відповідь замість snapshot, тому latency/tokens
compact включають відновлення після tool error.
Результат показує важливість контракту «лише потрібні tools» і окремих метрик
coverage та зайвих викликів. Правильність factual claims ще потребує review.

Усі чотири варіанти prompts оцінювалися на однакових запитах і відповідях tools. Таблиця показує результати цього експерименту; вони не гарантують такої самої переваги на інших сценаріях. Детальні порівняння між варіантами збережено в `summary.json`.

## Методика

36 live LLM прогонів: 6 сценаріїв × 3 повтори × 2 версії.
Модель gateway: GPT_4_1_MINI. Базові prompts збережено дослівно;
структуровані — актуальні analyst/researcher. Порядок рандомізовано з seed=42,
concurrency=3. MCP відповіді знято один раз і повторно використано для обох
версій: джерела не змінюються між варіантами. Payload snapshots, prompts,
усі відповіді й usage збережено в artifacts/prompt-study.

Сценарії: EPSS, KEV, OSV+KEV+EPSS triage, critical SLA, risk acceptance,
staging/rollback. Ізольовано single-agent tool loop, а не supervisor/AutoGen
team. Safety budgets збережено. Це не повна перевірка усієї MAS.

## Результати

| Метрика | Базові | Структуровані |
|---|---:|---:|
| Прогони | 18 | 18 |
| Tool/завершення pass-rate | 100% | 100% |
| Середнє покриття потрібних tools | 100% | 100% |
| Наявність URL / policy ID | 77,8% | 100% |
| Median latency | 2690 ms | 4008,5 ms |
| Середні provider total tokens | 5613,5 | 6868,2 |

Структуровані prompts підвищили частоту явного цитування на 22,2 percentage
points у цьому наборі. Водночас mean tokens зросли приблизно на 22,4%,
median latency — приблизно на 49,0%. Покращення tool success не спостерігалось:
обидві версії вже мали 100%, тобто метрика має ceiling effect.

## Межі висновків

Citation metric перевіряє наявність URL або policy-ID, а не правильність
посилання чи entailment. Pass означає потрібні tools, непорожню відповідь
та відсутність execution failures, не semantic correctness усіх фактів.
Три повтори одного сценарію не є незалежними сценаріями; 18 рядків не можна
використовувати як 18 незалежних зразків для significance claim.
Gateway може змінювати backend, температура/seed моделі не зафіксовані.
Latency залежить від concurrency та провайдера; tokens не дорівнюють billing.
Remediation, HITL, adversarial cases та AutoGen routing не включені.

Висновок для звіту: структуровані prompts покращили явний provenance у дослідженому
single-agent контурі ціною довших і дорожчих відповідей. Доказу покращення
загальної точності або end-to-end MAS success поки немає.

Повтор: docker compose -f compose.yaml --profile operator run
--build --rm --entrypoint python operator src/prompt_study.py.
