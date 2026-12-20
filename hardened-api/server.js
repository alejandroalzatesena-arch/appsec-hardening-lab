'use strict';

/*
 * Versión endurecida. Cada corrección está marcada con [FIX-n]
 * y se corresponde con el informe reports/0n-*.md
 */

const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const { getDb } = require('./db');

/* ---------- Configuración robusta por entorno ---------- */
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_ISSUER = process.env.JWT_ISSUER || 'appsec-hardening-lab';
const JWT_AUDIENCE = process.env.JWT_AUDIENCE || 'appsec-lab-client';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '15m';

// [FIX-4] Fail-closed: sin secreto fuerte, el proceso no arranca.
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET debe estar definido y tener al menos 32 caracteres');
}

const CORS_ALLOWED_ORIGINS = (process.env.CORS_ALLOWED_ORIGINS ||
  'http://localhost:3000,http://127.0.0.1:3000')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const app = express();
const db = getDb();
const PORT = process.env.PORT || 3000;

app.disable('x-powered-by');

// [FIX-5] Cabeceras de seguridad: CSP, HSTS, nosniff, DENY, referrer, etc.
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      baseUri: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      formAction: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      upgradeInsecureRequests: [],
    },
  },
  hsts: { maxAge: 15552000, includeSubDomains: true, preload: true },
  referrerPolicy: { policy: 'no-referrer' },
  frameguard: { action: 'deny' },
  noSniff: true,
}));

// [FIX-3] Allowlist explícita. Nunca se refleja un origen arbitrario.
app.use(cors({
  origin: (origin, callback) => {
    if (!origin) return callback(null, true); // clientes sin Origin (curl, server-to-server)
    if (CORS_ALLOWED_ORIGINS.includes(origin)) return callback(null, true);
    return callback(null, false); // sin cabecera ACAO -> el navegador bloquea
  },
  credentials: true,
  allowedHeaders: ['Content-Type', 'Authorization'],
  methods: ['GET', 'POST', 'OPTIONS'],
  maxAge: 600,
}));

app.use(express.json({ limit: '16kb' }));

// [FIX-4] Firma con algoritmo explícito, TTL corto, issuer y audience.
function signToken(user) {
  return jwt.sign(
    { sub: String(user.id), username: user.username, role: user.role },
    JWT_SECRET,
    {
      algorithm: 'HS256',
      expiresIn: JWT_EXPIRES_IN,
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
    }
  );
}

// [FIX-4] Verificación estricta: SOLO HS256 + issuer + audience + sin tolerancia de reloj.
function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing token' });

  try {
    req.user = jwt.verify(token, JWT_SECRET, {
      algorithms: ['HS256'],
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
      clockTolerance: 0,
    });
    return next();
  } catch (_) {
    // No se filtra el motivo: no facilitar oracle de validación.
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString('hex');
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, mode: 'hardened' });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username || '');
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  const candidate = hashPassword(String(password || ''), user.username);
  const a = Buffer.from(candidate, 'hex');
  const b = Buffer.from(user.password_hash, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  res.json({ token: signToken(user), token_type: 'Bearer', expires_in: JWT_EXPIRES_IN });
});

app.get('/api/search', (req, res) => {
  const q = String(req.query.q ?? '');

  // [FIX-1] Consulta parametrizada: la entrada nunca se concatena al SQL.
  const sql =
    'SELECT id, name, description, price FROM products ' +
    'WHERE name LIKE ? OR description LIKE ?';
  const like = `%${q}%`;
  const rows = db.prepare(sql).all(like, like);

  res.json({ query: q, count: rows.length, rows });
});

app.get('/api/documents/:id', auth, (req, res) => {
  const doc = db
    .prepare('SELECT id, owner_id, title, content FROM documents WHERE id = ?')
    .get(req.params.id);

  if (!doc) return res.status(404).json({ error: 'Not found' });

  // [FIX-2] Autorización a nivel de objeto: el recurso debe pertenecer al usuario.
  if (String(doc.owner_id) !== String(req.user.sub)) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  res.json(doc);
});

app.get('/api/profile', auth, (req, res) => {
  res.json({ id: req.user.sub, username: req.user.username, role: req.user.role });
});

app.get('/api/boom', (_req, _res, next) => {
  next(new Error('Synthetic failure for stack trace demo'));
});

// [FIX-5] Error handler genérico: detalle solo en logs, ID de correlación al cliente.
app.use((err, _req, res, next) => {
  if (res.headersSent) return next(err);
  const correlationId = crypto.randomUUID();
  console.error(`[error ${correlationId}]`, err);
  res.status(500).json({ error: 'Internal server error', correlationId });
});

app.listen(PORT, () => {
  console.log(`[hardened-api] escuchando en 0.0.0.0:${PORT} (solo local)`);
});
