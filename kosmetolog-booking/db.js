const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');
const bcrypt = require('bcrypt');

const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const dbPath = path.join(dataDir, 'app.sqlite');
const db = new Database(dbPath);

db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('client','cosmetolog')),
  name TEXT
);

CREATE TABLE IF NOT EXISTS slots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  starts_at TEXT NOT NULL,
  duration_min INTEGER NOT NULL DEFAULT 60,
  capacity INTEGER NOT NULL DEFAULT 1,
  created_by INTEGER NOT NULL,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS bookings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slot_id INTEGER NOT NULL,
  client_id INTEGER NOT NULL,
  notes TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (slot_id) REFERENCES slots(id) ON DELETE CASCADE,
  FOREIGN KEY (client_id) REFERENCES users(id) ON DELETE CASCADE,
  UNIQUE(slot_id, client_id)
);
`);

function ensureAdminUser() {
  const email = process.env.ADMIN_EMAIL || 'admin@local';
  const name = process.env.ADMIN_NAME || 'Kosmetolog';
  const existing = db.prepare('SELECT id FROM users WHERE role = ? LIMIT 1').get('cosmetolog');
  if (!existing) {
    const rawPass = process.env.ADMIN_PASSWORD || 'admin123';
    const passwordHash = bcrypt.hashSync(rawPass, 12);
    const info = db
      .prepare('INSERT INTO users (email, password_hash, role, name) VALUES (?, ?, ?, ?)')
      .run(email.toLowerCase(), passwordHash, 'cosmetolog', name);
    console.log('Seeded cosmetologist admin:', email, '(id:', info.lastInsertRowid + ')');
  }
}

module.exports = { db, ensureAdminUser };