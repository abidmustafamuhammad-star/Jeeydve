'use strict';

const Database = require('better-sqlite3');
const path     = require('path');
const crypto   = require('crypto');

const DB_PATH = path.join(__dirname, 'nokosotp.db');
const db      = new Database(DB_PATH);

// Aktifkan WAL mode untuk performa lebih baik
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ============================================================
// BUAT TABEL
// ============================================================
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id           TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    username     TEXT UNIQUE NOT NULL,
    email        TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    balance      INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL DEFAULT 'active',
    total_deposit INTEGER NOT NULL DEFAULT 0,
    total_order   INTEGER NOT NULL DEFAULT 0,
    total_refund  INTEGER NOT NULL DEFAULT 0,
    total_tx      INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at   TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token      TEXT UNIQUE NOT NULL,
    expires_at TEXT NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS otp_orders (
    id                TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id           TEXT NOT NULL REFERENCES users(id),
    server            TEXT NOT NULL,
    provider_order_id TEXT NOT NULL,
    service_name      TEXT NOT NULL,
    country           TEXT NOT NULL DEFAULT '',
    operator          TEXT NOT NULL DEFAULT '',
    phone_number      TEXT NOT NULL DEFAULT '',
    price             INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'ACTIVE',
    otp_code          TEXT,
    otp_message       TEXT,
    otp_received_at   TEXT,
    expires_at        TEXT,
    refund_status     TEXT NOT NULL DEFAULT 'none',
    idempotency_key   TEXT UNIQUE,
    created_at        TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS deposits (
    id                   TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id              TEXT NOT NULL REFERENCES users(id),
    invoice              TEXT UNIQUE NOT NULL,
    amount               INTEGER NOT NULL,
    status               TEXT NOT NULL DEFAULT 'pending',
    payment_method       TEXT,
    pakasir_order_id     TEXT,
    webhook_received     INTEGER NOT NULL DEFAULT 0,
    webhook_received_at  TEXT,
    completed_at         TEXT,
    created_at           TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at           TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS webhook_logs (
    id         TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    source     TEXT NOT NULL,
    order_id   TEXT NOT NULL,
    payload    TEXT,
    processed  INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(source, order_id)
  );

  CREATE TABLE IF NOT EXISTS balance_transactions (
    id          TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id     TEXT NOT NULL REFERENCES users(id),
    type        TEXT NOT NULL,
    amount      INTEGER NOT NULL,
    balance_before INTEGER NOT NULL DEFAULT 0,
    balance_after  INTEGER NOT NULL DEFAULT 0,
    reference_id TEXT,
    description TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id         TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id    TEXT,
    action     TEXT NOT NULL,
    details    TEXT,
    ip_address TEXT,
    status     TEXT NOT NULL DEFAULT 'success',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

// ============================================================
// RPC EQUIVALENTS (atomic operations)
// ============================================================

// Potong saldo user secara atomic
function deductBalance(userId, amount, referenceId, description) {
  const trx = db.transaction(() => {
    const user = db.prepare('SELECT balance FROM users WHERE id = ?').get(userId);
    if (!user) throw new Error('User tidak ditemukan');
    if (user.balance < amount) throw new Error('Saldo tidak cukup');

    const newBalance = user.balance - amount;
    db.prepare('UPDATE users SET balance = ?, total_order = total_order + ?, updated_at = datetime(\'now\') WHERE id = ?')
      .run(newBalance, amount, userId);

    db.prepare(`INSERT INTO balance_transactions (user_id, type, amount, balance_before, balance_after, reference_id, description)
      VALUES (?, 'debit', ?, ?, ?, ?, ?)`)
      .run(userId, amount, user.balance, newBalance, referenceId || null, description || null);

    return { success: true, balance: newBalance };
  });
  return trx();
}

// Tambah saldo user secara atomic
function creditBalance(userId, amount, type, referenceId, description) {
  const trx = db.transaction(() => {
    const user = db.prepare('SELECT balance, total_deposit FROM users WHERE id = ?').get(userId);
    if (!user) throw new Error('User tidak ditemukan');

    const newBalance = user.balance + amount;
    const isDeposit  = type === 'deposit';

    db.prepare(`UPDATE users SET balance = ?,
      total_deposit = total_deposit + ?,
      total_tx = total_tx + 1,
      updated_at = datetime('now')
      WHERE id = ?`)
      .run(newBalance, isDeposit ? amount : 0, userId);

    db.prepare(`INSERT INTO balance_transactions (user_id, type, amount, balance_before, balance_after, reference_id, description)
      VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(userId, type, amount, user.balance, newBalance, referenceId || null, description || null);

    return { success: true, balance: newBalance };
  });
  return trx();
}

// Proses refund order
function processRefund(orderId, userId) {
  const trx = db.transaction(() => {
    const order = db.prepare('SELECT * FROM otp_orders WHERE id = ? AND user_id = ?').get(orderId, userId);
    if (!order) return { success: false, error: 'Order tidak ditemukan' };
    if (order.refund_status === 'refunded') return { success: false, error: 'Sudah direfund' };

    db.prepare('UPDATE otp_orders SET refund_status = \'refunded\', updated_at = datetime(\'now\') WHERE id = ?')
      .run(orderId);

    const user = db.prepare('SELECT balance FROM users WHERE id = ?').get(userId);
    const newBalance = (user?.balance || 0) + order.price;

    db.prepare('UPDATE users SET balance = ?, total_refund = total_refund + ?, updated_at = datetime(\'now\') WHERE id = ?')
      .run(newBalance, order.price, userId);

    db.prepare(`INSERT INTO balance_transactions (user_id, type, amount, balance_before, balance_after, reference_id, description)
      VALUES (?, 'refund', ?, ?, ?, ?, ?)`)
      .run(userId, order.price, user?.balance || 0, newBalance, orderId, `Refund order #${orderId}`);

    return { success: true, balance: newBalance };
  });
  return trx();
}

module.exports = { db, deductBalance, creditBalance, processRefund };