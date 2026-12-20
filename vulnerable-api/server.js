'use strict';

/*
 * SOLO PARA USO LOCAL / EDUCATIVO.
 * Este archivo contiene 5 fallos controlados, marcados con [VULN-n].
 * No añadir más vulnerabilidades: el laboratorio debe tener exactamente 5.
 */

const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const { getDb } = require('./db');

const app = express();
const db = getDb();
const PORT = process.env.PORT || 3000;

// [VULN-4] Secreto débil y conocido, con fallback inseguro.
const JWT_SECRET = process.env.VULN_JWT_SECRET || 'secret';

app.use(express.json());

// [VULN-3] CORS permisivo: refleja cualquier origen y permite credenciales.
app.use(cors({ origin: true, credentials: true }));

// [VULN-4] Token sin expiración, sin issuer/audience y con secreto predecible.
function signToken(user) {
  return jwt.sign(
    { sub: String(user.id), username: user.username, role: user.role },
    JWT_SECRET
  );
}

// [VULN-4] Verificación sin lista blanca de algoritmos, issuer ni audience.
function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing token' });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    return next();
  } catch (_) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString('hex');
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, mode: 'vulnerable' });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  // Consulta parametrizada: NO es el punto de inyección del laboratorio.
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username || '');
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  const candidate = hashPassword(String(password || ''), user.username);
  const a = Buffer.from(candidate, 'hex');
  const b = Buffer.from(user.password_hash, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  res.json({ token: signToken(user), token_type: 'Bearer' });
});

app.get('/api/search', (req, res) => {
  const q = String(req.query.q ?? '');

  // [VULN-1] Concatenación directa de entrada del usuario en la consulta SQL.
  const sql =
    `SELECT id, name, description, price FROM products ` +
    `WHERE name LIKE '%${q}%' OR description LIKE '%${q}%'`;

  const rows = db.prepare(sql).all();
  res.json({ query: q, count: rows.length, rows });
});

app.get('/api/documents/:id', auth, (req, res) => {
  const doc = db
    .prepare('SELECT id, owner_id, title, content FROM documents WHERE id = ?')
    .get(req.params.id);

  if (!doc) return res.status(404).json({ error: 'Not found' });

  // [VULN-2] Se devuelve el documento sin comprobar que pertenezca a req.user.
  res.json(doc);
});

app.get('/api/profile', auth, (req, res) => {
  res.json({ id: req.user.sub, username: req.user.username, role: req.user.role });
});

app.get('/api/boom', (_req, _res, next) => {
  next(new Error('Synthetic failure for stack trace demo'));
});

// [VULN-5] Sin helmet y error handler que devuelve el mensaje y el stack al cliente.
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(PORT, () => {
  console.log(`[vulnerable-api] escuchando en 0.0.0.0:${PORT} (solo local)`);
});
