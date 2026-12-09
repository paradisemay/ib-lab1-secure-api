# Защищённый REST API с интеграцией в CI/CD (ИБ, ЛР №1)

Учебный проект по дисциплине **«Информационная безопасность»** (Университет ИТМО): защищённый REST API на **Python / Flask + SQLite** с базовыми мерами защиты от уязвимостей из OWASP Top 10 и автоматизированными SAST/SCA-проверками в **GitHub Actions**.

## Стек технологий

- **Backend:** Python 3.12, Flask 3.1.3, Gunicorn
- **БД:** SQLite (параметризованные SQL-запросы через `sqlite3`)
- **Безопасность:** `bcrypt` (хэширование паролей), `PyJWT` (JWT HS256), `MarkupSafe` (экранирование пользовательских данных)
- **CI/CD и проверки безопасности:** GitHub Actions, `pytest`, `Bandit` (SAST), `pip-audit` (SCA), `Trivy` (SCA + поиск секретов)

## Методы API

| Метод | Эндпоинт | Доступ | Описание |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Публичный | Проверка работоспособности сервиса |
| `POST` | `/auth/register` | Публичный | Регистрация нового пользователя (логин + пароль) |
| `POST` | `/auth/login` | Публичный | Аутентификация пользователя и выдача JWT-токена |
| `GET` | `/api/data` | Только с JWT | Получение списка заметок текущего пользователя |
| `POST` | `/api/data` | Только с JWT | Создание новой заметки (данные привязаны к пользователю из JWT) |

### Локальный запуск

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export JWT_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 run.py
```

### Примеры вызовов (`curl`)

```bash
# 1. Регистрация пользователя
curl -s -X POST http://127.0.0.1:5000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username": "student", "password": "StrongPassword123!"}'

# 2. Проверка, что доступ без токена запрещён (ожидается HTTP 401)
curl -i http://127.0.0.1:5000/api/data

# 3. Аутентификация и получение JWT
TOKEN=$(curl -s -X POST http://127.0.0.1:5000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "student", "password": "StrongPassword123!"}' \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["access_token"])')

# 4. Создание заметки (проверка экранирования XSS)
curl -s -X POST http://127.0.0.1:5000/api/data \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"title": "<b>Отчёт</b>", "content": "<script>alert(1)</script> Заметка по ИБ"}'

# 5. Получение списка заметок с валидным JWT
curl -s http://127.0.0.1:5000/api/data \
  -H "Authorization: Bearer $TOKEN"
```

## Реализованные меры защиты

### 1. Защита от SQL-инъекций (SQLi — OWASP A03:2021)
- Все запросы к SQLite выполняются исключительно через **параметризованные запросы** (`?`-плейсхолдеры `sqlite3`), без конкатенации строк и `f-string`.
- Входные параметры проходят строгую валидацию типов, длины и формата (регулярное выражение для `username`, ограничения длины `password`, `title`, `content`).
- В автотестах (`tests/test_api.py`) проверяется, что передача SQL-метасимволов в поле логина безопасно отклоняется с кодом `401`.

### 2. Защита от XSS (OWASP A03:2021)
- Все пользовательские строковые поля (`username`, `title`, `content`) перед возвратом в JSON-ответах API проходят экранирование через `markupsafe.escape()` (`app/security.py:sanitize_text`), преобразуя `<`, `>`, `"`, `'`, `&` в HTML-сущности (`&lt;`, `&gt;` и т.д.).
- Дополнительно через хук `after_request` для всех ответов API выставляются защитные HTTP-заголовки:
  - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Cache-Control: no-store`

### 3. Защита от Broken Authentication & Broken Access Control (OWASP A07:2021, A01:2021)
- **Хэширование паролей:** пароли хэшируются с помощью алгоритма **bcrypt** с индивидуальной криптостойкой солью (`bcrypt.gensalt(rounds=12)`). Пароли никогда не хранятся в открытом виде и не возвращаются в ответах.
- **JWT-аутентификация:** при успешном входе выдаётся подписанный токен `HS256` (`PyJWT`) с обязательными полями `sub`, `username`, `iat`, `exp` (время жизни по умолчанию 30 минут). Секретный ключ подписи задаётся через переменную окружения `JWT_SECRET_KEY` (в разработке генерируется через `secrets.token_urlsafe(32)`, без жёстко зашитых секретов в коде).
- **Middleware проверки токена (`@require_auth`):** проверяет заголовок `Authorization: Bearer <token>`, подпись, алгоритм (`algorithms=["HS256"]`), срок действия и существование пользователя в БД.
- **Изоляция данных и защита от перечисления пользователей:** при ошибке входа всегда возвращается унифицированный ответ `401 Invalid credentials`; выборка в `GET /api/data` фильтруется строго по `user_id` из проверенного JWT.

## CI/CD Pipeline и сканеры безопасности

Конфигурация [`.github/workflows/ci.yml`](.github/workflows/ci.yml) автоматически запускается при каждом `push` и `pull_request` в ветку `main` и выполняет три джобы:
1. **Unit & Security Tests (`pytest`)** — проверка функциональности API, хэширования bcrypt, отказа доступа без/с просроченным JWT, защиты от SQLi, экранирования XSS и изоляции данных пользователей.
2. **SAST (`Bandit`)** — статический анализ исходного кода (`app/`, `run.py`) с сохранением отчёта `bandit-report.json` в артефакты.
3. **SCA (`pip-audit` & `Trivy`)** — анализ зависимостей `requirements.txt` и репозитория на известные уязвимости (CVE/OSV/GHSA) и утечки секретов.

> При первичной проверке `pip-audit` выявил известные уязвимости в `PyJWT==2.10.1`; зависимость была обновлена до `PyJWT==2.15.1` (а также обновлены `bcrypt`, `MarkupSafe`, `gunicorn`), после чего сканеры подтвердили отсутствие уязвимостей.

### Результаты проверок (скриншоты)

**Успешный прогон GitHub Actions (`pytest`, SAST Bandit, SCA pip-audit & Trivy):**

![GitHub Actions Summary](docs/screenshots/02_actions_summary.png)

**Логи сканеров SAST (Bandit) и SCA (`pip-audit`, Trivy):**

![SAST and SCA Logs](docs/screenshots/05_ci_sast_sca_logs.png)

**Тестирование API и мер защиты через `curl`:**

![API curl Testing](docs/screenshots/01_curl_api_test.png)

