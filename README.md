# AppSec Hardening Lab

> ⚠️ **Uso exclusivo local, educativo y autorizado.**
> Este laboratorio incluye código **intencionalmente vulnerable** para práctica de seguridad de aplicaciones. Ejecútalo solo en `localhost`/Docker y prueba payloads únicamente contra sistemas propios o con autorización explícita por escrito. Ver [`WARNING.md`](./WARNING.md).

Laboratorio práctico de **AppSec** que expone la misma mini-API en dos versiones:

- **`vulnerable-api`** (puerto `3001`): contiene exactamente 5 fallos controlados.
- **`hardened-api`** (puerto `3002`): implementa la misma funcionalidad con las contramedidas.

La idea es comparar request a request: el mismo payload que compromete la versión vulnerable debe ser bloqueado o neutralizado por la versión endurecida.

## Resultado de verificación (Docker)

La prueba automatizada se ejecutó con Docker Compose y validó los 5 controles:

| # | Hallazgo | Resultado | Evidencia |
|---|---|---:|---|
| 1 | SQL Injection | ✅ PASS | vulnerable: bypass y volcado `users`; hardened: consulta parametrizada |
| 2 | IDOR en lectura por ID | ✅ PASS | vulnerable: `200` al leer documento ajeno; hardened: `403` |
| 3 | CORS permisivo con credenciales | ✅ PASS | vulnerable refleja origen hostil; hardened solo allowlist |
| 4 | JWT sin validación estricta/expiración corta | ✅ PASS | vulnerable acepta token forjado/sin `exp`; hardened `401` + TTL 15m |
| 5 | Falta de headers y stack traces | ✅ PASS | vulnerable filtra stack; hardened headers seguros + error genérico |

Reporte generado por la prueba: [`reports/verification-results.md`](./reports/verification-results.md) (se crea/actualiza al ejecutar el verificador; está ignorado por git).

## Hallazgos incluidos (exactamente 5)

| # | Vulnerabilidad | Remediación | Endpoint | Informe |
|---|---|---|---|---|
| 1 | SQL Injection | Consultas parametrizadas / prepared statements | `GET /api/search?q=` | [reports/01-sql-injection.md](./reports/01-sql-injection.md) |
| 2 | IDOR en lectura de recurso por ID | Validación de ownership (`owner_id` vs `req.user.sub`) | `GET /api/documents/:id` | [reports/02-idor.md](./reports/02-idor.md) |
| 3 | CORS permisivo con credenciales | Allowlist explícita de orígenes | Todas (middleware) | [reports/03-cors.md](./reports/03-cors.md) |
| 4 | JWT sin validación estricta ni expiración corta | `HS256` fijo, `iss`/`aud`, `exp` corto, secreto robusto por entorno | `POST /api/login` + Bearer | [reports/04-jwt.md](./reports/04-jwt.md) |
| 5 | Falta de cabeceras de seguridad y stack traces | `helmet` + error handler genérico con `correlationId` | Todas (demo `GET /api/boom`) | [reports/05-headers-stack-traces.md](./reports/05-headers-stack-traces.md) |

## Arquitectura

```text
appsec-hardening-lab/
├── docker-compose.yml            # Orquestación local (puertos bind a 127.0.0.1)
├── .env.example                  # Plantilla de configuración
├── WARNING.md                    # Advertencia de uso autorizado
├── vulnerable-api/               # API con 5 fallos controlados [VULN-n]
│   ├── Dockerfile
│   ├── package.json
│   ├── db.js                     # SQLite en memoria + datos semilla
│   └── server.js
├── hardened-api/                 # Misma API endurecida [FIX-n]
│   ├── Dockerfile
│   ├── package.json
│   ├── db.js
│   └── server.js
├── reports/                      # 1 informe Markdown por hallazgo
│   ├── README.md
│   ├── 01-sql-injection.md
│   ├── 02-idor.md
│   ├── 03-cors.md
│   ├── 04-jwt.md
│   ├── 05-headers-stack-traces.md
│   └── verification-results.md
└── scripts/
    ├── verify.js                 # Verificación automatizada (Node, sin deps npm)
    ├── verify.sh
    └── verify.ps1
```

## Requisitos

- Docker Engine + Docker Compose v2
- (Opcional) Node.js 20+ para ejecutar el verificador fuera de Docker

## Ejecución local

```bash
cp .env.example .env
docker compose up -d --build
```

Comprobación rápida:

```bash
curl http://127.0.0.1:3001/api/health
curl http://127.0.0.1:3002/api/health
```

## Verificación automatizada

```bash
docker compose --profile verify run --rm verify
```

El script espera a que ambas APIs estén listas, ejecuta las pruebas de los 5 hallazgos, imprime `PASS/FAIL` y genera `reports/verification-results.md`. Devuelve código de salida `0` solo si los 5 controles pasan.

También puede ejecutarse en host (con las APIs levantadas):

```bash
node scripts/verify.js
```

## Endpoints

| Método | Ruta | Auth | Descripción |
|---|---|---:|---|
| GET | `/api/health` | No | Healthcheck |
| POST | `/api/login` | No | Login y emisión de JWT |
| GET | `/api/search?q=` | No | Búsqueda de productos (caso SQLi) |
| GET | `/api/documents/:id` | Bearer | Lectura de documento (caso IDOR) |
| GET | `/api/profile` | Bearer | Perfil del token (caso JWT) |
| GET | `/api/boom` | No | Error sintético (caso stack trace/headers) |

Usuarios semilla: `alice/alice123`, `bob/bob123`, `admin/admin123`. Documentos: `1,3` de Alice, `2` de Bob, `4` de Admin.

## Prueba manual rápida (local)

```bash
# 1) SQLi (vulnerable devuelve volcado; hardened no)
curl "http://127.0.0.1:3001/api/search?q=%27%20UNION%20SELECT%20id%2Cusername%2Cpassword_hash%2Capi_token%20FROM%20users%20--%20"
curl "http://127.0.0.1:3002/api/search?q=%27%20UNION%20SELECT%20id%2Cusername%2Cpassword_hash%2Capi_token%20FROM%20users%20--%20"

# 2) IDOR (token de Alice leyendo doc de Bob)
TOKEN=$(curl -s -X POST http://127.0.0.1:3001/api/login -H "Content-Type: application/json" -d '{"username":"alice","password":"alice123"}' | node -p "JSON.parse(require('fs').readFileSync(0,'utf8')).token")
curl -i -H "Authorization: Bearer $TOKEN" http://127.0.0.1:3001/api/documents/2
curl -i -H "Authorization: Bearer $TOKEN" http://127.0.0.1:3002/api/documents/2

# 3) CORS (origen hostil)
curl -i -H "Origin: https://evil.example" http://127.0.0.1:3001/api/health
curl -i -H "Origin: https://evil.example" http://127.0.0.1:3002/api/health

# 5) Stack trace vs error genérico
curl -i http://127.0.0.1:3001/api/boom
curl -i http://127.0.0.1:3002/api/boom
```

## Notas de seguridad

- No expongas este laboratorio a Internet.
- Los secretos de `.env` son de ejemplo local; no los reutilices.
- El API endurecido falla al arrancar si `JWT_SECRET` es corto o falta (fail-closed).
- Las correcciones son didácticas y deben complementarse con controles reales (TLS, rate limiting, logging centralizado, gestión de secretos, pruebas SAST/DAST, etc.).

## Licencia / propósito

Material educativo para práctica de hardening en entorno controlado.

