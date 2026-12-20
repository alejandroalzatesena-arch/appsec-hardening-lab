# 02 — IDOR en la lectura de recurso por ID

| Campo | Valor |
|---|---|
| **Severidad** | Alta |
| **CWE** | CWE-639: Authorization Bypass Through User-Controlled Key |
| **OWASP** | A01:2021 – Broken Access Control |
| **Endpoint** | `GET /api/documents/:id` (requiere Bearer) |
| **Archivo** | `vulnerable-api/server.js` → `app.get('/api/documents/:id', ...)` |

## Descripción

La ruta autentica al usuario pero **no comprueba que el documento solicitado le pertenezca**. Cualquier usuario con un token válido puede enumerar el parámetro `:id` y leer documentos ajenos.

```js
// vulnerable-api/server.js  [VULN-2]
const doc = db
  .prepare('SELECT id, owner_id, title, content FROM documents WHERE id = ?')
  .get(req.params.id);
if (!doc) return res.status(404).json({ error: 'Not found' });
// Falta: comparison entre doc.owner_id y req.user.sub
res.json(doc);
```

## Prueba de concepto (solo en localhost)

```bash
TOKEN=$(curl -s -X POST http://localhost:3001/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice123"}' | jq -r .token)

# Alice intenta leer el documento 2, que es de Bob
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:3001/api/documents/2
# 200 OK -> {"id":2,"owner_id":2,"title":"Bob private note","content":"Bob secret content B"}

curl -i -H "Authorization: Bearer $TOKEN" http://localhost:3002/api/documents/2
# 403 Forbidden
```

## Impacto

- Violación de confidencialidad entre usuarios (multi-tenancy).
- Posible Impacto en integridad si el mismo patrón se repite en endpoints de escritura.
- Cumplimiento: incumple RGPD u obligaciones de segregación de datos.

## Remediación aplicada

Autorización a nivel de objeto antes de devolver el recurso:

```js
// hardened-api/server.js  [FIX-2]
if (!doc) return res.status(404).json({ error: 'Not found' });
if (String(doc.owner_id) !== String(req.user.sub)) {
  return res.status(403).json({ error: 'Forbidden' });
}
res.json(doc);
```

Recomendaciones adicionales para producción:

- Derivar el filtro desde el contexto autenticado (`WHERE id = ? AND owner_id = ?`) en lugar de comprobar después; así se evita filtrar la existencia del recurso.
- Usar identificadores opacos (UUID) para reducir la enumeración, **sin sustituir** la autorización.
- Centralizar las decisiones de autorización en un middleware/política, no repetirlas por controlador.

## Verificación automatizada

`scripts/verify.js` (control 2) inicia sesión como Alice en ambas APIs y comprueba:

- `/api/documents/1` (propio) → `200` en ambas.
- `/api/documents/2` (de Bob) → `200` con contenido de Bob en `vulnerable-api`, `403` en `hardened-api`.

## Referencias

- OWASP: [IDOR Prevention](https://owasp.org/www-community/attacks/Insecure_Direct_Object_Reference)
- OWASP ASVS v4: capítulo 4 (Access Control)
- CWE-639: https://cwe.mitre.org/data/definitions/639.html
