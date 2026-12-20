# 05 — Falta de cabeceras de seguridad y exposición de stack traces

| Campo | Valor |
|---|---|
| **Severidad** | Media |
| **CWE** | CWE-209 (information exposure through error message) / CWE-693 (protection mechanism failure) |
| **OWASP** | A05:2021 – Security Misconfiguration |
| **Endpoint** | Todas las rutas; demostrado en `GET /api/boom` |
| **Archivo** | `vulnerable-api/server.js` → error handler final |

## Descripción

El API vulnerable no instala `helmet` y su error handler devuelve el stack al cliente:

```js
// vulnerable-api/server.js  [VULN-5]
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: err.message, stack: err.stack }); // filtrado
});
```

Además, Express añade `X-Powered-By: Express`, que revela la tecnología y facilita el fingerprinting.

Faltan, entre otras: `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security` y `Referrer-Policy`.

## Prueba de concepto (solo en localhost)

```bash
curl -i http://localhost:3001/api/health
# X-Powered-By: Express
# (sin CSP, nosniff, frame-options, HSTS ni referrer-policy)

curl -i http://localhost:3001/api/boom
# HTTP/1.1 500
# {"error":"Synthetic failure for stack trace demo","stack":"Error: ...\n    at /app/server.js:..."}

curl -i http://localhost:3002/api/health
# Content-Security-Policy: default-src 'self'; ...
# X-Content-Type-Options: nosniff
# X-Frame-Options: DENY
# Strict-Transport-Security: max-age=15552000; includeSubDomains; preload
# Referrer-Policy: no-referrer
# (sin X-Powered-By)

curl -i http://localhost:3002/api/boom
# {"error":"Internal server error","correlationId":"..."}
```

## Impacto

- El stack revela rutas internas, nombres de archivo, versiones y librerías → acelera explotación de otros fallos.
- Sin `nosniff`: riesgo de MIME sniffing.
- Sin `X-Frame-Options`/CSP: clickjacking.
- Sin HSTS: degradación a HTTP y ataques MITM (en entornos con TLS).
- `X-Powered-By` facilita ataques dirigidos a versiones concretas de Express.

## Remediación aplicada

```js
// hardened-api/server.js  [FIX-5]
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: { useDefaults: false, directives: { /* default-src 'self', frame-ancestors 'none', ... */ } },
  hsts: { maxAge: 15552000, includeSubDomains: true, preload: true },
  referrerPolicy: { policy: 'no-referrer' },
  frameguard: { action: 'deny' },
  noSniff: true,
}));

app.use((err, _req, res, next) => {
  if (res.headersSent) return next(err);
  const correlationId = crypto.randomUUID();
  console.error(`[error ${correlationId}]`, err);   // detalle SOLO en logs
  res.status(500).json({ error: 'Internal server error', correlationId });
});
```

El ID de correlación permite al soporte localizar el error en los logs sin revelar información al cliente. En producción, envía los logs a un sistema centralizado con niveles y redacción de datos sensibles.

## Verificación automatizada

`scripts/verify.js` (control 5) exige que:

- `vulnerable-api` no devuelva ninguna de las 5 cabeceras y sí `X-Powered-By`.
- `hardened-api` devuelva las 5 cabeceras y no `X-Powered-By`.
- `/api/boom` filtre `stack` en vulnerable y devuelva `{"error":"Internal server error"}` en hardened.

## Referencias

- OWASP: [Secure Headers](https://owasp.org/www-project-secure-headers/)
- MDN: [Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)
- Helmet.js: https://helmetjs.github.io/
- CWE-209: https://cwe.mitre.org/data/definitions/209.html
