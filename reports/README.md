# Informes de hallazgos

Índice de los 5 hallazgos controlados del laboratorio. Cada informe documenta el fallo en `vulnerable-api`, su prueba de concepto, el impacto y la remediación aplicada en `hardened-api`.

| # | Hallazgo | CWE | OWASP Top 10 (2021) | Endpoint | Informe |
|---|---|---|---|---|---|
| 1 | SQL Injection | CWE-89 | A03: Injection | `GET /api/search` | [01-sql-injection.md](./01-sql-injection.md) |
| 2 | IDOR / Broken Object Level Authorization | CWE-639 | A01: Broken Access Control | `GET /api/documents/:id` | [02-idor.md](./02-idor.md) |
| 3 | CORS permisivo con credenciales | CWE-942 | A05: Security Misconfiguration | Todas las rutas | [03-cors.md](./03-cors.md) |
| 4 | JWT sin validación estricta ni expiración corta | CWE-347 / CWE-613 | A02 / A07 | `POST /api/login`, Bearer auth | [04-jwt.md](./04-jwt.md) |
| 5 | Cabeceras de seguridad ausentes y stack traces | CWE-209 / CWE-693 | A05: Security Misconfiguration | Todas las rutas | [05-headers-stack-traces.md](./05-headers-stack-traces.md) |

`verification-results.md` se genera automáticamente al ejecutar `scripts/verify.js` y se sobreescribe en cada ejecución.

> ⚠️ Uso exclusivamente local y autorizado. Ver [`../WARNING.md`](../WARNING.md).
