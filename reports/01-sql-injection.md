# 01 — SQL Injection en `/api/search`

| Campo | Valor |
|---|---|
| **Severidad** | Crítica (CVSS 9.8 equivalente en un despliegue real) |
| **CWE** | CWE-89: Improper Neutralization of Special Elements used in an SQL Command |
| **OWASP** | A03:2021 – Injection |
| **Endpoint** | `GET /api/search?q=<entrada>` |
| **Archivo** | `vulnerable-api/server.js` → `app.get('/api/search', ...)` |

## Descripción

El parámetro `q` se concatena directamente dentro de una consulta SQL:

```js
// vulnerable-api/server.js  [VULN-1]
const q = String(req.query.q ?? '');
const sql =
  `SELECT id, name, description, price FROM products ` +
  `WHERE name LIKE '%${q}%' OR description LIKE '%${q}%'`;
const rows = db.prepare(sql).all();
```

La entrada del usuario cambia la **estructura** de la consulta. No hay separación entre código y datos.

## Prueba de concepto (solo en localhost)

```bash
# Bypass: devuelve los 5 productos en lugar de los 2 que coinciden con "Widget"
curl 'http://localhost:3001/api/search?q=Widget'
curl 'http://localhost:3001/api/search?q=%27%20OR%201%3D1%20--%20'

# Exfiltración: el payload cierra el LIKE y hace UNION con la tabla users
curl 'http://localhost:3001/api/search?q=%27%20UNION%20SELECT%20id%2Cusername%2Cpassword_hash%2Capi_token%20FROM%20users%20--%20'
```

Payload legible: `' UNION SELECT id, username, password_hash, api_token FROM users -- `

SQL resultante (el `--` comenta el resto):

```sql
SELECT id, name, description, price FROM products
WHERE name LIKE '%' UNION SELECT id, username, password_hash, api_token FROM users -- ...
```

El resultado filtra `api_token` y `password_hash` de todos los usuarios, incluido `admin`.

## Impacto

- Lectura arbitraria de tablas (incluso las que no están expuestas por la API).
- Exfiltración de `api_token`, hashes y datos de otros inquilinos.
- En función de los privilegios del DB usuario: modificación (`INSERT`/`UPDATE`/`DELETE`) o escalada.

## Remediación aplicada

`hardened-api/server.js` usa **prepared statements** (parámetros enlazados):

```js
// hardened-api/server.js  [FIX-1]
const sql =
  'SELECT id, name, description, price FROM products ' +
  'WHERE name LIKE ? OR description LIKE ?';
const like = `%${q}%`;
const rows = db.prepare(sql).all(like, like);
```

El driver envía la consulta y los valores por separado, por lo que `'` no puede alterar la gramática SQL. Medidas complementarias ya aplicadas en el laboratorio: `express.json({ limit: '16kb' })` y una cuenta de base de datos con privilegios mínimos en un despliegue real. Para búsquedas con `LIKE`, además, conviene escapar `%` y `_` si el usuario no debe usarlos como comodines.

## Verificación automatizada

`scripts/verify.js` (control 1) comprueba que:

1. El payload `' OR 1=1 -- ` devuelve **más** filas que una búsqueda normal en `vulnerable-api`.
2. El payload `UNION ...` filtra `TOKEN_ADMIN_SUPER_SECRET` en `vulnerable-api`.
3. Ambos payloads devuelven `count = 0` y ningún token en `hardened-api`.

## Referencias

- OWASP: [SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- CWE-89: https://cwe.mitre.org/data/definitions/89.html
