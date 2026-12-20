# 03 — CORS permisivo con credenciales

| Campo | Valor |
|---|---|
| **Severidad** | Media-Alta |
| **CWE** | CWE-942: Permissive Cross-domain Policy with Untrusted Domains |
| **OWASP** | A05:2021 – Security Misconfiguration |
| **Endpoint** | Todas las rutas (middleware global) |
| **Archivo** | `vulnerable-api/server.js` → `app.use(cors({ origin: true, credentials: true }))` |

## Descripción

El middleware refleja **cualquier** valor del header `Origin` y además habilita credenciales:

```js
// vulnerable-api/server.js  [VULN-3]
app.use(cors({ origin: true, credentials: true }));
```

`origin: true` en la librería `cors` equivale a "devuelve el origen de la petición". Combinado con `Access-Control-Allow-Credentials: true`, cualquier sitio web puede leer respuestas autenticadas (cookies o `Authorization`) si el usuario visitante tiene una sesión válida.

## Prueba de concepto (solo en localhost)

```bash
curl -i -H 'Origin: https://evil.example' http://localhost:3001/api/health
# Access-Control-Allow-Origin: https://evil.example
# Access-Control-Allow-Credentials: true
# Vary: Origin

curl -i -H 'Origin: https://evil.example' http://localhost:3002/api/health
# (sin Access-Control-Allow-Origin -> el navegador bloquea la lectura)

curl -i -H 'Origin: http://localhost:3000' http://localhost:3002/api/health
# Access-Control-Allow-Origin: http://localhost:3000
# Access-Control-Allow-Credentials: true
```

## Impacto

- Un origen malicioso puede realizar peticiones autenticadas y leer la respuesta (robo de datos de la cuenta del usuario).
- Con `Access-Control-Allow-Origin: *` + credenciales, los navegadores lo rechazan; por eso el patrón peligroso real es **reflejar el origen**, como aquí.

## Remediación aplicada

Allowlist explícita, configurable por entorno, y sin reflejo de orígenes arbitrarios:

```js
// hardened-api/server.js  [FIX-3]
const CORS_ALLOWED_ORIGINS = (process.env.CORS_ALLOWED_ORIGINS ||
  'http://localhost:3000,http://127.0.0.1:3000')
  .split(',').map((s) => s.trim()).filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin) return callback(null, true);
    if (CORS_ALLOWED_ORIGINS.includes(origin)) return callback(null, true);
    return callback(null, false); // sin ACAO
  },
  credentials: true,
  allowedHeaders: ['Content-Type', 'Authorization'],
  methods: ['GET', 'POST', 'OPTIONS'],
  maxAge: 600,
}));
```

Notas: el esquema, el host y el puerto deben coincidir exactamente; evita sufijos comodín como `*.example.com` si se usan credenciales. CORS **no** es un control de autenticación: los clientes que no son navegadores pueden ignorarlo.

## Verificación automatizada

`scripts/verify.js` (control 3) envía `Origin: https://evil.example` a ambas APIs y exige:

- `vulnerable-api`: ACAO reflejado y `Access-Control-Allow-Credentials: true`.
- `hardened-api`: ACAO ausente para el origen hostil y presente para `http://localhost:3000`.

## Referencias

- MDN: [CORS and credentials](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS#credentials)
- OWASP: [Cross-Origin Resource Sharing (CORS) misconfiguration](https://owasp.org/www-community/vulnerabilities/CORS_Misconfiguration)
- PortSwigger: [CORS vulnerabilities](https://portswigger.net/web-security/cors)
