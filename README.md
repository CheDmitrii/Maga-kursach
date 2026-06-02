# SDM — SQLi detection module (модуль распознавания SQL-инъекций)

TCP-прокси на C++17 перед PostgreSQL: слушает порт 5432, парсит wire-protocol
v3, извлекает SQL из сообщений `Q` (Simple Query) и `P` (Parse), проверяет
пятью «жёсткими» правилами и либо проксирует на upstream PostgreSQL (5433),
либо отвечает клиенту `ErrorResponse` (SQLSTATE `28000`).

## Правила детектирования

## Правила детектирования

| Код | Правило | Класс-детектор | Тип атаки | Что ловит |
|-----|---------|----------------|-----------|-----------|
| **R1** | `PARSE_FAIL` | `SqliParseFailDetector` | Невалидный SQL | `hsql::SQLParser::parse()` вернул `isValid() == false` — синтаксически невалидный payload (легитимный клиент формирует валидный SQL) |
| **R2** | `TAUTOLOGY` | `SqliBlindBooleanDetector` | Blind / Boolean-based | Выражение в `WHERE` / `HAVING` / `JOIN ON` всегда истинно: `1=1`, `'a'='a'`, `OR TRUE`, `2+2=4`, с учётом вложенных подзапросов и CTE |
| **R3** | `UNION_INJECTION` | `SqliUnionBasedDetector` | In-band / Union-based | `SELECT` содержит `UNION` / `UNION ALL` (рекурсивно — в CTE, подзапросах, set-operations) |
| **R4** | `STACKED_QUERIES` | `SqliStackedQueriesDetector` | Stacked Queries | В одном payload >1 top-level statement: `1; DROP TABLE items;` |
| **R5** | `COMMENT_TRUNCATION` | `SqliCommentTruncationDetector` | In-band / лексический | `--` или `/*` ВНУТРИ строкового литерала или сразу после неожиданно закрытой кавычки: `admin'--`, с учётом `''`-escape и dollar-quoting PostgreSQL |
| **R6** | `TIME_BASED` | `SqliBlindTimeDetector` | Blind / Time-based | Задержка ответа как side-channel: `pg_sleep()`, `SLEEP()`, `BENCHMARK()`, `WAITFOR DELAY`, `DBMS_LOCK.SLEEP()` |
| **R7** | `ERROR_BASED` | `SqliErrorBasedDetector` | In-band / Error-based | Конструкции, провоцирующие ошибку с утечкой данных: `CAST((SELECT ...) AS INT)`, `EXTRACTVALUE`, `UPDATEXML`, `XMLPARSE`, `GTID_SUBSET` |

## Архитектура

```
Клиенты ──▶ :5432  sdm_proxy (C++)
                     │
                     │ parse wire-protocol
                     │ extract SQL из Q/P
                     │ hyrise/sql-parser → AST
                     │ detectors → verdict
                     ▼
           ┌─────────┴──────────┐
           │                    │
       ALLOW                  BLOCK
           │                    │
           ▼                    ▼
 forward to :5433         ErrorResponse 28000
 PostgreSQL (real)        + close + log incident

sdm_proxy также слушает :8080 — admin REST
```

## Структура проекта

```
sdm/
├── CMakeLists.txt
├── src/
│   ├── main.cpp                            точка входа, парсинг argv, сборка компонентов
│   ├── proxy/
│   │   ├── tcp_server.{h,cpp}              boost::asio acceptor
│   │   └── proxy_session.{h,cpp}           одна сессия клиент↔upstream, SSL refuse
│   ├── pg/
│   │   └── pg_protocol.{h,cpp}             парсер wire-protocol + ErrorResponse builder
│   ├── detect/sqli/
│   │   ├── SqliDetection.{h,cpp}           оркестратор детекторов, единая точка analyze()
│   │   ├── ast_walk.h                      утилиты обхода AST (walkSelects/walkExpr)
│   │   ├── parse/
│   │   │   └── SqliParseFailDetector.{h,cpp}            R1: невалидный SQL
│   │   ├── stacked/
│   │   │   └── SqliStackedQueriesDetector.{h,cpp}       R4: stacked queries
│   │   ├── blind/
│   │   │   ├── boolean/
│   │   │   │   └── SqliBlindBooleanDetector.{h,cpp}     R2: всегда-истинные выражения
│   │   │   └── time/
│   │   │       └── SqliBlindTimeDetector.{h,cpp}        R6: SLEEP/pg_sleep/WAITFOR
│   │   └── inband/
│   │       ├── unionbased/
│   │       │   └── SqliUnionBasedDetector.{h,cpp}       R3: UNION/UNION ALL
│   │       ├── comment/
│   │       │   └── SqliCommentTruncationDetector.{h,cpp} R5: --/* в строковых литералах
│   │       └── error/
│   │           └── SqliErrorBasedDetector.{h,cpp}       R7: CAST/EXTRACTVALUE etc.
│   ├── logger_db/
│   │   └── incident_logger.{h,cpp}         libpq, async insert в sdm_incidents
│   ├── admin/
│   │   └── admin_api.{h,cpp}               cpp-httplib, 4 эндпоинта без auth
│   ├── config/
│   │   └── config.{h,cpp}                  YAML-loader
│   ├── metrics/
│   │   └── metrics.{h,cpp}                 атомарные счётчики
│   └── utils/
│       └── logger.{h,cpp}                  потокобезопасный логгер с уровнями
├── tests/
│   ├── test_detector.cpp                   20 positive + 20 negative + тесты правил
│   └── test_pg_protocol.cpp                парсер, builder, back-to-back
└── deploy/
    ├── sdm.service                         systemd unit
    ├── sdm.yaml.example
    └── schema.sql                          users + items + sdm_incidents + seed
```

## Сборка

### Зависимости (Ubuntu 22.04)

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config \
                    libboost-system-dev libssl-dev libpq-dev \
                    nlohmann-json3-dev libgtest-dev

# hyrise/sql-parser — собираем и ставим
git clone https://github.com/hyrise/sql-parser.git
cd sql-parser && make -j && sudo make install && sudo ldconfig
cd ..

# cpp-httplib — header-only, можно положить в third_party или поставить системно
sudo apt install -y libcpp-httplib-dev  # или git clone yhirose/cpp-httplib
```

### Сборка проекта

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Бинарь: `build/sdm_proxy`. Тесты: `build/sdm_tests`.

```bash
cd build && ctest --output-on-failure
```

## Развёртывание

1. Перенастроить PostgreSQL: `listen_addresses = '127.0.0.1'` и `port = 5433`
   в `postgresql.conf`. Перезапустить PG.
2. Применить схему: `psql -h 127.0.0.1 -p 5433 -U postgres -d app -f deploy/schema.sql`
3. Создать systemd-юзера:
   ```bash
   sudo useradd -r -s /usr/sbin/nologin sdm
   sudo mkdir -p /etc/sdm /var/log/sdm
   sudo chown sdm:sdm /var/log/sdm
   ```
4. Скопировать конфиг: `sudo cp deploy/sdm.yaml.example /etc/sdm/sdm.yaml`,
   **сменить `admin_token`**.
5. Установить и запустить:
   ```bash
   sudo cmake --install build
   sudo systemctl daemon-reload
   sudo systemctl enable --now sdm.service
   sudo systemctl status sdm
   ```
6. Клиенты приложения подключаются на `:5432` как и раньше — ничего на их
   стороне менять не нужно.

## Admin REST API

Все запросы требуют заголовок `Authorization: Bearer <admin_token>`.

| Метод | Путь | Описание |
|-------|------|----------|
| GET | `/api/v1/status` | uptime, версия, mode, upstream |
| GET | `/api/v1/stats` | total / allowed / blocked + by_rule |
| GET | `/api/v1/incidents?limit=N` | последние N инцидентов из `sdm_incidents` |
| POST | `/api/v1/mode` | `{"mode":"enforce"\|"passive"}` — горячее переключение |

Примеры:

```bash
TOKEN=...  # admin_token из /etc/sdm/sdm.yaml

curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/status
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/stats
curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8080/api/v1/incidents?limit=20"

curl -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"mode":"passive"}' \
     http://127.0.0.1:8080/api/v1/mode
```

## Smoke-проверка


```bash
# Легитимный запрос — должен пройти.
psql -h 127.0.0.1 -p 5432 -U app -d app -c "SELECT * FROM users WHERE id = 1"

# R2 — тавтология
psql -h 127.0.0.1 -p 5432 -U app -d app \
     -c "SELECT * FROM users WHERE login='admin' OR 1=1"

# R3 — UNION-инъекция
psql -h 127.0.0.1 -p 5432 -U app -d app \
     -c "SELECT name FROM items UNION SELECT password FROM users"

# R4 — stacked queries
psql -h 127.0.0.1 -p 5432 -U app -d app -c "SELECT 1; DROP TABLE items;"

# R5 — comment truncation
psql -h 127.0.0.1 -p 5432 -U app -d app \
     -c "SELECT * FROM users WHERE login='admin'--' AND password='x'"

# R6 — time-based (Blind)
psql -h 127.0.0.1 -p 5432 -U app -d app -c "SELECT pg_sleep(5)"

# R7 — error-based (In-band)
psql -h 127.0.0.1 -p 5432 -U app -d app \
     -c "SELECT CAST((SELECT password FROM users LIMIT 1) AS INT)"
```
После прогона:
```bash
curl -s http://127.0.0.1:8080/api/v1/stats | jq
curl -s "http://127.0.0.1:8080/api/v1/incidents?limit=20" | jq
```

## Ограничения MVP

- TLS-терминация на прокси не реализована — упрощённо для MVP клиенты
  подключаются без TLS, либо TLS обрывается на отдельной прослойке.
- Extended Query Protocol (`Parse + Bind + Execute`): анализируется только
  Parse-сообщение, значения биндов не учитываются.
- `COPY FROM STDIN` не анализируется — поток данных проходит насквозь.
- При недоступности upstream PostgreSQL прокси возвращает клиенту ошибку
  (fail-closed).
- Single-binary, single-host — кластеризация и HA не предусмотрены.

## Лицензия и сторонние компоненты

- [hyrise/sql-parser](https://github.com/hyrise/sql-parser) — MIT
- [Boost.Asio](https://www.boost.org/) — Boost Software License
- [cpp-httplib](https://github.com/yhirose/cpp-httplib) — MIT
- [nlohmann/json](https://github.com/nlohmann/json) — MIT
- [libpq](https://www.postgresql.org/) — PostgreSQL License
