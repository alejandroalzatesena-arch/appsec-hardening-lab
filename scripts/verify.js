#!/usr/bin/env node
'use strict';

/*
 * Verificación automatizada de los 5 controles del laboratorio.
 * Uso exclusivo en local / educativo. Ver ../WARNING.md
 *
 * - Dentro de Docker: docker compose --profile verify run --rm verify
 * - Desde el host:    node scripts/verify.js   (lee ../.env automáticamente)
 *
 * Requiere Node 18+ (fetch global). No necesita paquetes npm: firma JWT con crypto.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

/* ---------- Carga mínima de .env ---------- */
function loadDotEnv(file) {
  try {
    const text = fs.readFileSync(file, 'utf8');
    for (const line of text.split(/\r?\n/)) {
      const m = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
      if (!m || process.env[m[1]] !== undefined) continue;
      let v = m[2];
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      process.env[m[1]] = v;
    }
  } catch (_) { /* sin .env: se usan valores por defecto */ }
}
loadDotEnv(path.resolve(__dirname, '..', '.env'));

const VULN_URL = (process.env.VULN_URL || 'http://localhost:3001').replace(/\/$/, '');
const HARDENED_URL = (process.env.HARDENED_URL || 'http://localhost:3002').replace(/\/$/, '');
const VULN_SECRET = process.env.VULN_JWT_SECRET || 'secret';
const HARDENED_SECRET = process.env.HARDENED_JWT_SECRET || '';
const AUDIENCE = process.env.JWT_AUDIENCE || 'appsec-lab-client';
const REPORT_PATH = process.env.REPORT_PATH ||
  path.resolve(__dirname, '..', 'reports', 'verification-results.md');

/* ---------- JWT HS256 sin dependencias ---------- */
const b64u = (value) => Buffer.from(value).toString('base64url');

function signHS256(payload, secret) {
  const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64u(JSON.stringify(payload));
  const s = crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${s}`;
}

function decodeJwt(token) {
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
  } catch (_) {
    return null;
  }
}

/* ---------- Utilidades HTTP ---------- */
async function req(base, pathname, opts = {}) {
  const { method = 'GET', headers = {}, body, origin } = opts;
  const h = { ...headers };
  if (origin) h['Origin'] = origin;
  if (body !== undefined) h['Content-Type'] = 'application/json';

  const response = await fetch(`${base}${pathname}`, {
    method,
    headers: h,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    redirect: 'manual',
  });
  const text = await response.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) { /* respuesta no JSON */ }

  return { status: response.status, headers: response.headers, text, json };
}

async function waitFor(base, label, tries = 40, delayMs = 1000) {
  for (let i = 0; i < tries; i++) {
    try {
      const r = await req(base, '/api/health');
      if (r.status === 200) return true;
    } catch (_) { /* todavía no está levantada */ }
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  }
  console.error(`No se pudo alcanzar ${label} en ${base}`);
  return false;
}

async function login(base, username, password) {
  const r = await req(base, '/api/login', {
    method: 'POST',
    body: { username, password },
  });
  return { status: r.status, token: r.json && r.json.token };
}

/* ---------- Motor de resultados ---------- */
const results = [];

function record(id, title, ok, detail) {
  results.push({ id, title, ok, detail });
  const tag = ok ? '\x1b[32mPASS\x1b[0m' : '\x1b[31mFAIL\x1b[0m';
  console.log(`[${tag}] ${id}. ${title}\n        ${detail}`);
}

async function main() {
  console.log('=== appsec-hardening-lab :: verificación automatizada ===');
  console.log('Uso exclusivo en local / autorizado. No explotes sistemas de terceros.\n');
  console.log(`vulnerable-api -> ${VULN_URL}`);
  console.log(`hardened-api   -> ${HARDENED_URL}\n`);

  if (!(await waitFor(VULN_URL, 'vulnerable-api'))) process.exit(2);
  if (!(await waitFor(HARDENED_URL, 'hardened-api'))) process.exit(2);

  const OR_BYPASS = "' OR 1=1 -- ";
  const UNION_DUMP = "' UNION SELECT id, username, password_hash, api_token FROM users -- ";

  /* ---- 1. SQL Injection ---- */
  {
    const baseline = await req(VULN_URL, '/api/search?q=Widget');
    const vBypass = await req(VULN_URL, `/api/search?q=${encodeURIComponent(OR_BYPASS)}`);
    const vUnion = await req(VULN_URL, `/api/search?q=${encodeURIComponent(UNION_DUMP)}`);
    const hBypass = await req(HARDENED_URL, `/api/search?q=${encodeURIComponent(OR_BYPASS)}`);
    const hUnion = await req(HARDENED_URL, `/api/search?q=${encodeURIComponent(UNION_DUMP)}`);

    const bypassWorks = (vBypass.json?.count || 0) > (baseline.json?.count || 0);
    const dumpWorks = vUnion.text.includes('TOKEN_ADMIN_SUPER_SECRET') ||
                      vUnion.text.includes('TOKEN_ALICE_SUPER_SECRET');
    const hardenedSafe = (hBypass.json?.count || 0) === 0 && !hUnion.text.includes('TOKEN_');

    record(1, 'SQL Injection', bypassWorks && dumpWorks && hardenedSafe,
      `vulnerable: bypass=${bypassWorks}, volcado de users=${dumpWorks}; ` +
      `hardened: parametrizado=${hardenedSafe}`);
  }

  /* ---- 2. IDOR ---- */
  {
    const lv = await login(VULN_URL, 'alice', 'alice123');
    const lh = await login(HARDENED_URL, 'alice', 'alice123');
    const bearerV = { Authorization: `Bearer ${lv.token}` };
    const bearerH = { Authorization: `Bearer ${lh.token}` };

    const vOwn = await req(VULN_URL, '/api/documents/1', { headers: bearerV });
    const vOther = await req(VULN_URL, '/api/documents/2', { headers: bearerV });
    const hOwn = await req(HARDENED_URL, '/api/documents/1', { headers: bearerH });
    const hOther = await req(HARDENED_URL, '/api/documents/2', { headers: bearerH });

    const ok = vOwn.status === 200 &&
      vOther.status === 200 && vOther.text.includes('Bob') &&
      hOwn.status === 200 && hOther.status === 403;

    record(2, 'IDOR en lectura de documento', ok,
      `vulnerable: propio=${vOwn.status}, ajeno=${vOther.status}; ` +
      `hardened: propio=${hOwn.status}, ajeno=${hOther.status}`);
  }

  /* ---- 3. CORS ---- */
  {
    const evil = 'https://evil.example';
    const trusted = 'http://localhost:3000';
    const v = await req(VULN_URL, '/api/health', { origin: evil });
    const h = await req(HARDENED_URL, '/api/health', { origin: evil });
    const hOk = await req(HARDENED_URL, '/api/health', { origin: trusted });

    const vAcao = v.headers.get('access-control-allow-origin');
    const hAcao = h.headers.get('access-control-allow-origin');
    const hOkAcao = hOk.headers.get('access-control-allow-origin');

    const ok = vAcao === evil &&
      v.headers.get('access-control-allow-credentials') === 'true' &&
      hAcao !== evil && hOkAcao === trusted;

    record(3, 'CORS permisivo con credenciales', ok,
      `vulnerable ACAO=${vAcao}; hardened ACAO(hostil)=${hAcao || '(ausente)'}, ` +
      `ACAO(confiable)=${hOkAcao || '(ausente)'}`);
  }

  /* ---- 4. JWT ---- */
  {
    const lv = await login(VULN_URL, 'alice', 'alice123');
    const lh = await login(HARDENED_URL, 'alice', 'alice123');
    const vPayload = decodeJwt(lv.token) || {};
    const hPayload = decodeJwt(lh.token) || {};

    // Token forjado con el secreto débil conocido, sin exp y con role=admin.
    const forged = signHS256(
      { sub: '3', username: 'admin', role: 'admin' }, VULN_SECRET);
    const vForged = await req(VULN_URL, '/api/profile', {
      headers: { Authorization: `Bearer ${forged}` },
    });
    const hForged = await req(HARDENED_URL, '/api/profile', {
      headers: { Authorization: `Bearer ${forged}` },
    });

    // Firma válida con el secreto del hardened, pero issuer hostil.
    const now = Math.floor(Date.now() / 1000);
    const badIssuer = signHS256(
      { sub: '1', username: 'alice', role: 'user', iss: 'evil',
        aud: AUDIENCE, iat: now, exp: now + 600 },
      HARDENED_SECRET);
    const hBadIssuer = await req(HARDENED_URL, '/api/profile', {
      headers: { Authorization: `Bearer ${badIssuer}` },
    });
    const hValid = await req(HARDENED_URL, '/api/profile', {
      headers: { Authorization: `Bearer ${lh.token}` },
    });

    const ttl = (hPayload.exp || 0) - (hPayload.iat || 0);
    const shortExpiry = ttl > 0 && ttl <= 900;
    const ok = !vPayload.exp && shortExpiry &&
      vForged.status === 200 && hForged.status === 401 &&
      hBadIssuer.status === 401 && hValid.status === 200;

    record(4, 'JWT sin validación estricta ni expiración corta', ok,
      `vulnerable: sin exp=${!vPayload.exp}, forjado aceptado=${vForged.status === 200}; ` +
      `hardened: TTL=${ttl}s, forjado=${hForged.status}, issuer inválido=${hBadIssuer.status}, ` +
      `válido=${hValid.status}`);
  }

  /* ---- 5. Headers + stack traces ---- */
  {
    const required = [
      'content-security-policy',
      'x-content-type-options',
      'x-frame-options',
      'strict-transport-security',
      'referrer-policy',
    ];
    const v = await req(VULN_URL, '/api/health');
    const h = await req(HARDENED_URL, '/api/health');
    const vMissing = required.filter((k) => !v.headers.get(k));
    const hMissing = required.filter((k) => !h.headers.get(k));

    const vBoom = await req(VULN_URL, '/api/boom');
    const hBoom = await req(HARDENED_URL, '/api/boom');
    const vLeak = vBoom.status === 500 && /\bat\s+\S+\s+\(|\/app\/|Error:/.test(vBoom.text);
    const hGeneric = hBoom.status === 500 &&
      !/stack/i.test(hBoom.text) &&
      hBoom.json?.error === 'Internal server error';

    const ok = vMissing.length === required.length &&
      hMissing.length === 0 &&
      Boolean(v.headers.get('x-powered-by')) &&
      !h.headers.get('x-powered-by') &&
      vLeak && hGeneric;

    record(5, 'Cabeceras de seguridad y stack traces', ok,
      `vulnerable: faltan ${vMissing.length}/${required.length} headers, stack filtrado=${vLeak}; ` +
      `hardened: faltan ${hMissing.length}/${required.length}, error genérico=${hGeneric}`);
  }

  const passed = results.filter((r) => r.ok).length;
  console.log(`\nResultado: ${passed}/${results.length} controles correctos.`);

  const md = [
    '# Resultado de la verificación automatizada',
    '',
    `Generado: ${new Date().toISOString()}`,
    '',
    `- vulnerable-api: \`${VULN_URL}\``,
    `- hardened-api: \`${HARDENED_URL}\``,
    '',
    '| # | Hallazgo | Resultado | Detalle |',
    '|---|----------|-----------|---------|',
    ...results.map((r) =>
      `| ${r.id} | ${r.title} | ${r.ok ? '✅ PASS' : '❌ FAIL'} | ${String(r.detail).replace(/\|/g, '\\|')} |`),
    '',
    `**Total: ${passed}/${results.length}**`,
    '',
    '> Uso exclusivamente local y autorizado.',
    '',
  ];

  try {
    fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
    fs.writeFileSync(REPORT_PATH, md.join('\n'), 'utf8');
    console.log(`Informe Markdown: ${REPORT_PATH}`);
  } catch (e) {
    console.warn(`No se pudo escribir el informe: ${e.message}`);
  }

  process.exit(passed === results.length ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
