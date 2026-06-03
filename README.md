# OPA Auth Service

HTTP-сервис на Go с Bearer JWT и авторизацией через OPA, встроенную как библиотека.

## Что внутри

- `GET /resource` защищён Bearer-токеном.
- JWT claims замоканы через HMAC HS256 и claim `roles`.
- Middleware на каждый запрос формирует OPA input:

```json
{
  "method": "GET",
  "path": "/resource",
  "roles": ["reader"]
}
```

- Rego policy разрешает:
  - `admin` для любого метода;
  - `reader` только для `GET`;
  - всё остальное запрещено через `default allow := false`.
- `PrepareForEval` вызывается один раз при создании `Authorizer`; prepared query переиспользуется между запросами.
- `403` возвращается с понятным JSON-телом.

## Запуск

```bash
export JWT_SECRET='local-dev-secret-change-me'
go run ./cmd/server
```

По умолчанию сервис слушает `:8080` и читает `policy/authz.rego`. `JWT_SECRET` обязателен и должен совпадать у сервера и генератора тестовых токенов.

Настройки через env:

```bash
JWT_SECRET='local-dev-secret-change-me' ADDR=:8080 POLICY_PATH=policy/authz.rego go run ./cmd/server
```

## Curl

Разрешённый запрос с ролью `reader`:

```bash
export JWT_SECRET='local-dev-secret-change-me'
TOKEN=$(go run ./cmd/token -roles reader)
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:8080/resource
```

Запрещённый запрос:

```bash
export JWT_SECRET='local-dev-secret-change-me'
TOKEN=$(go run ./cmd/token -roles guest)
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:8080/resource
```

Ожидаемый ответ:

```json
{"error":"forbidden","message":"access denied by policy"}
```

## Тесты

Go-тесты:

```bash
go test ./...
```

Policy-тесты, если `opa` установлен:

```bash
opa test ./policy
```

Policy-тесты без глобальной установки OPA:

```bash
go run github.com/open-policy-agent/opa@v1.17.0 test ./policy
```
