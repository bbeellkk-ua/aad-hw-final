# Langfuse

Langfuse 4.104.0 запускається окремим Compose-файлом: web/worker, PostgreSQL,
ClickHouse, Redis та MinIO. AI Gateway вимкнено. UI і object storage доступні
лише через localhost; порти баз не публікуються.

## Конфігурація та запуск

У локальному `.env` задайте випадкові `POSTGRES_PASSWORD`, `SALT`,
`ENCRYPTION_KEY` (64 hex символи), `CLICKHOUSE_PASSWORD`, `REDIS_AUTH`,
`MINIO_ROOT_PASSWORD`, `NEXTAUTH_SECRET`, `LANGFUSE_PUBLIC_KEY`,
`LANGFUSE_SECRET_KEY` та `LANGFUSE_USER_PASSWORD`.
Не публікуйте файл і не змінюйте database passwords без міграції наявних volumes.

```bash
docker compose -f compose.observability.yaml config --quiet
docker compose -f compose.observability.yaml up -d
docker compose -f compose.observability.yaml ps
curl --fail http://localhost:3000/api/public/health
```

Перший запуск виконує міграції. UI: http://localhost:3000.
Організація AAD Final, проєкт MAS та користувач `operator@example.test`
ініціалізуються конфігурацією Compose. Пароль — `LANGFUSE_USER_PASSWORD`.

## Traces

Основний Compose використовує ту саму мережу `aad-final` і адресу
`http://langfuse-web:3000`. У `.env` обох стеків мають бути ті самі project keys.
Tracing увімкнено за замовчуванням; `LANGFUSE_TRACING=false` вимикає експорт.
SDK експортує traces через OTEL та flush після завершення короткоживучого CLI.

Інструментовані LangGraph nodes, ReAct agents, MCP executor, AutoGen team/tools,
CLI та рішення HITL. Input/output санітизуються; credentials, PII й thought
поля маскуються. Interrupt відображається як pause.

Перевірені screenshots: `artifacts/screenshots/langfuse-traces.png` та
`langfuse-autogen-trace.png`. API readback: `payload-trace.json`.
Backend restart persistence: `artifacts/observability-persistence.json`.

## Зупинка

```bash
docker compose -f compose.observability.yaml down
```

Volumes зберігаються, повторний `up -d` відновлює дані. Обидва Compose-файли
мають `name: aad-final`; не використовуйте `--remove-orphans`, щоб не видалити
контейнери іншого стеку.

**Незворотне видалення Langfuse traces/users/projects:**

```bash
docker compose -f compose.observability.yaml down -v
```

Команда видаляє volumes цього файлу, не SQLite state основного Compose.
