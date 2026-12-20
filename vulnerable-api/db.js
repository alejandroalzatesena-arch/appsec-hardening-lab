'use strict';

const crypto = require('crypto');
const Database = require('better-sqlite3');

let _db;

/** Base de datos en memoria: misma semilla en vulnerable-api y hardened-api. */
function getDb() {
  if (_db) return _db;

  const db = new Database(':memory:');
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE users (
      id           INTEGER PRIMARY KEY,
      username     TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role         TEXT NOT NULL,
      api_token    TEXT NOT NULL
    );
    CREATE TABLE products (
      id          INTEGER PRIMARY KEY,
      name        TEXT NOT NULL,
      description TEXT NOT NULL,
      price       REAL NOT NULL
    );
    CREATE TABLE documents (
      id       INTEGER PRIMARY KEY,
      owner_id INTEGER NOT NULL REFERENCES users(id),
      title    TEXT NOT NULL,
      content  TEXT NOT NULL
    );
  `);

  // Hash determinista con sal por usuario (fuera del alcance de los 5 hallazgos).
  const hash = (password, salt) => crypto.scryptSync(password, salt, 32).toString('hex');

  const insertUser = db.prepare(
    'INSERT INTO users (id, username, password_hash, role, api_token) VALUES (?, ?, ?, ?, ?)'
  );
  [
    [1, 'alice', 'alice123', 'user',  'TOKEN_ALICE_SUPER_SECRET'],
    [2, 'bob',   'bob123',   'user',  'TOKEN_BOB_SUPER_SECRET'],
    [3, 'admin', 'admin123', 'admin', 'TOKEN_ADMIN_SUPER_SECRET'],
  ].forEach(([id, username, password, role, token]) =>
    insertUser.run(id, username, hash(password, username), role, token));

  const insertProduct = db.prepare(
    'INSERT INTO products (id, name, description, price) VALUES (?, ?, ?, ?)'
  );
  [
    [1, 'Widget Alpha',   'A useful widget',    9.99],
    [2, 'Widget Beta',    'Better widget',     19.99],
    [3, 'Gadget Gamma',   'Shiny gadget',      29.99],
    [4, 'Tool Delta',     'Heavy duty tool',   39.99],
    [5, 'Gizmo Epsilon',  'Tiny gizmo',         4.99],
  ].forEach((row) => insertProduct.run(...row));

  const insertDoc = db.prepare(
    'INSERT INTO documents (id, owner_id, title, content) VALUES (?, ?, ?, ?)'
  );
  [
    [1, 1, 'Alice private note', 'Alice secret content A'],
    [2, 2, 'Bob private note',   'Bob secret content B'],
    [3, 1, 'Alice invoice',      'Alice secret content C'],
    [4, 3, 'Admin plan',         'Admin secret content D'],
  ].forEach((row) => insertDoc.run(...row));

  _db = db;
  return db;
}

module.exports = { getDb };
