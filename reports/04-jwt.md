# 04 — JWT sin validación estricta ni expiración corta

| Campo | Valor |
|---|---|
| **Severidad** | Alta |
| **CWE** | CWE-347 (verificación criptográfica inadecuada) / CWE-613 (sesión sin expiración) |
| **OWASP** | A02:2021 – Cryptographic Failures / A07:2021 – Identification and Authentication Failures |
| **Endpoint** | `POST /api/login` y cualquier ruta con `Authorization: Bearer` |
| **Archivo** | `vulnerable-api/server.js` → `signToken()` y `auth()` |

## Descripción

El API vulnerable tiene cuatro problemas en el ciclo de vida del token:

1. **Secreto débil y predecible**: `'secret'` (con fallback al mismo valor si falta la variable de entorno).
2. **Sin expiración**: `jwt.sign(payload, SECRET)` no incluye `exp`; el token es válido para siempre.
3. **Sin `iss` / `aud`**: no se comprueba quién emitió el token ni para quién.
4. **Sin lista blanca de algoritmos**: `jwt.verify(token, SECRET)` acepta cualquier algoritmo que la librería permita.

```js
// vulnerable-api/server.js  [VULN-4]
const JWT_SECRET = process.env.VULN_JWT_SECRET || 'secret';
function signToken(user) {
  return jwt.sign({ sub: ..., username: ..., role: ... }, JWT_SECRET); // sin exp/iss/aud
}
req.user = jwt.verify(token, JWT_SECRET); // sin algorithms/issuer/audience
```

## Prueba de concepto (solo en localhost)

```bash
# 1) Token forjado con el secreto conocido, sin expiración y con role=admin
TOKEN=$(node -e '
const c=require("crypto");
const b=o=>Buffer.from(o).toString("base64url");
const h=b(JSON.stringify({alg:"HS256",typ:"JWT"}));
const p=b(JSON.stringify({sub:"3",username:"admin",role:"admin"}));
const s=c.createHmac("sha256","secret").update(h+"."+p).digest("base64url");
process.stdout.write(h+"."+p+"."+s);')

curl -i -H "Authorization: Bearer $TOKEN" http://localhost:3001/api/profile  # 200 (escalada)
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:3002/api/profile  # 401

# 2) El token legítimo del API vulnerable no contiene claim "exp"
curl -s -X POST http://localhost:3001/api/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice123"}' | jq -r '.token' | cut -d. -f2 | base64 -d
```

## Impacto

- Escalada de privilegios forzando `role: admin`.
- Tokens robados nunca caducan: no hay ventana de contención razonable.
- Posible reutilización de tokens entre entornos (sin `iss`/`aud`).

## Remediación aplicada

```js
// hardened-api/server.js  [FIX-4]
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET debe estar definido y tener al menos 32 caracteres');
}

function signToken(user) {
  return jwt.sign(
    { sub: String(user.id), username: user.username, role: user.role },
    JWT_SECRET,
    { algorithm: 'HS256', expiresIn: JWT_EXPIRES_IN,      // 15m
      issuer: JWT_ISSUER, audience: JWT_AUDIENCE }
  );
}

req.user = jwt.verify(token, JWT_SECRET, {
  algorithms: ['HS256'],
  issuer: JWT_ISSUER,
  audience: JWT_AUDIENCE,
  clockTolerance: 0,
});
```

Propiedades de la configuración endurecida:

| Propiedad | Valor |
|---|---|
| Secreto | `JWT_SECRET` desde entorno, ≥32 caracteres, fail-closed |
| Algoritmo | `HS256` fijado en firma y verificación |
| TTL | 15 minutos (`JWT_EXPIRES_IN`) |
| `iss` / `aud` | Verificados en cada petición |
| Fallo de verificación | `401` genérico, sin exponer el motivo |

Para producción añade rotación de claves (`kid` + JWKS), revocación por `jti`/denylist y usa `RS256`/`EdDSA` si los verificadores son externos.

## Verificación automatizada

`scripts/verify.js` (control 4) comprueba que:

- El token de login de `vulnerable-api` **no** tiene `exp`; el de `hardened-api` tiene `exp - iat <= 900 s`.
- Un token forjado con `VULN_JWT_SECRET` da `200` en vulnerable y `401` en hardened.
- Un token firmado con el secreto correcto pero con `iss: 'evil'` da `401` en hardened (aísla la validación de issuer).

## Referencias

- RFC 7519: https://www.rfc-editor.org/rfc/rfc7519
- OWASP: [JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- PortSwigger: [JWT attacks](https://portswigger.net/web-security/jwt)
