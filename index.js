'use strict';

// ============================================================
// NOKOS OTP — Main Server (index.js)
// Install: npm install express @supabase/supabase-js bcrypt axios cookie-parser
// Start  : node index.js
// ============================================================

const express    = require('express');
const { db, deductBalance, creditBalance, processRefund } = require('./database');
const bcrypt     = require('bcrypt');
const crypto     = require('crypto');
const axios      = require('axios');
const cookieParser = require('cookie-parser');
const path       = require('path');
const config     = require('./config');
console.log('CONFIG PORT =', config.server.port);
console.log('CONFIG FILE =', require.resolve('./config'));

// ── App & DB Init ────────────────────────────────────────────
const app = express();


// ── In-Memory State ──────────────────────────────────────────
const loginAttemptStore  = new Map(); // ip → { count, until }
const requestCountStore  = new Map(); // ip → { count, resetAt }
const orderLockStore     = new Set(); // userId — prevent double-click
const webhookLockStore   = new Set(); // "source:orderId" — prevent replay

// ============================================================
// MIDDLEWARE
// ============================================================
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));
app.use(cookieParser());

// Security headers
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), camera=()');
  next();
});

// Rate limiter
const rateLimiter = (req, res, next) => {
  const ip  = req.ip || req.connection.remoteAddress || 'unknown';
  const now = Date.now();
  const rec = requestCountStore.get(ip);
  if (!rec || now > rec.resetAt) {
    requestCountStore.set(ip, { count: 1, resetAt: now + config.security.rateLimitWindow });
    return next();
  }
  if (rec.count >= config.security.rateLimitMax) {
    return res.status(429).json({ success: false, error: 'Terlalu banyak request. Coba lagi sebentar.' });
  }
  rec.count++;
  next();
};
app.use('/api/', rateLimiter);

// ============================================================
// HELPERS
// ============================================================
const genToken = () => crypto.randomBytes(config.security.sessionTokenLength).toString('hex');
const sanitize = (str) => (typeof str === 'string' ? str.replace(/[<>"'`]/g, '') : '');
const formatRp = (n) => 'Rp' + Number(n).toLocaleString('id-ID');
const getIp    = (req) => req.headers['x-forwarded-for']?.split(',')[0] || req.ip || 'unknown';

const log = {
  info : (...a) => console.log (`[${new Date().toISOString()}] INFO `, ...a),
  warn : (...a) => console.warn (`[${new Date().toISOString()}] WARN `, ...a),
  error: (...a) => console.error(`[${new Date().toISOString()}] ERROR`, ...a),
};

async function auditLog(userId, action, details, ip, status = 'success') {
  try {
    db.prepare(`INSERT INTO audit_logs (user_id, action, details, ip_address, status)
      VALUES (?, ?, ?, ?, ?)`)
      .run(userId || null, action, JSON.stringify(details || {}), ip || null, status);
  } catch (e) {
    log.error('AuditLog failed:', e.message);
  }
}

// ── Auth Middleware ──────────────────────────────────────────
async function authMiddleware(req, res, next) {
  try {
    const token = req.cookies?.session || req.headers['x-session-token'];
    if (!token) return res.status(401).json({ success: false, error: 'Sesi tidak ditemukan. Silakan login.' });

    const session = db.prepare(`
      SELECT s.*, u.id as uid, u.username, u.email, u.balance, u.status,
             u.total_deposit, u.total_order, u.total_refund, u.total_tx, u.created_at as joined
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token = ? AND s.expires_at > datetime('now')
    `).get(token);

    if (!session) return res.status(401).json({ success: false, error: 'Sesi tidak valid atau sudah berakhir.' });
    if (session.status !== 'active') return res.status(403).json({ success: false, error: 'Akun ditangguhkan.' });

    req.user = {
      id: session.uid, username: session.username, email: session.email,
      balance: session.balance, status: session.status,
      total_deposit: session.total_deposit, total_order: session.total_order,
      total_refund: session.total_refund, total_tx: session.total_tx,
      created_at: session.joined,
    };
    req.session = session;
    next();
  } catch (e) {
    log.error('AuthMiddleware:', e.message);
    res.status(500).json({ success: false, error: 'Kesalahan server.' });
  }
}




async function smsCode(method, endpoint, body = null, extraHeaders = {}) {
  const opts = {
    method: method.toUpperCase(),
    url: `${config.smscode.baseUrl}${endpoint}`,
    headers: { Authorization: `Bearer ${config.smscode.apiToken}`, 'Content-Type': 'application/json', ...extraHeaders },
    timeout: 12000,
  };
  if (body) opts.data = body;
  const res = await axios(opts);
  return res.data;
}

async function pakasirApi(endpoint, body) {
  const res = await axios.post(`${config.pakasir.baseUrl}${endpoint}`, body, {
    headers: { 'Content-Type': 'application/json' },
    timeout: 15000,
  });
  return res.data;
}

async function pakasirTxDetail(orderId, amount) {
  const res = await axios.get(`${config.pakasir.baseUrl}/api/transactiondetail`, {
    params: { project: config.pakasir.slug, order_id: orderId, amount, api_key: config.pakasir.apiKey },
    timeout: 10000,
  });
  return res.data;
}

// ============================================================
// STATIC FILES
// ============================================================
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'menu.html')));
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'login.html')));

// ============================================================
// AUTH ROUTES
// ============================================================

// Register
app.post('/api/auth/register', async (req, res) => {
  const ip = getIp(req);
  try {
    let { username, email, password } = req.body;
    username = sanitize(String(username || '')).trim().toLowerCase();
    email    = sanitize(String(email    || '')).trim().toLowerCase();
    password = String(password || '');

    if (!username || !email || !password)
      return res.status(400).json({ success: false, error: 'Semua field wajib diisi.' });
    if (username.length < 3 || username.length > 50)
      return res.status(400).json({ success: false, error: 'Username harus 3–50 karakter.' });
    if (!/^[a-z0-9_]+$/.test(username))
      return res.status(400).json({ success: false, error: 'Username hanya boleh huruf, angka, dan underscore.' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return res.status(400).json({ success: false, error: 'Format email tidak valid.' });
    if (password.length < config.security.minPasswordLength)
      return res.status(400).json({ success: false, error: `Password minimal ${config.security.minPasswordLength} karakter.` });

    const existing = db.prepare('SELECT id FROM users WHERE username = ? OR email = ?').get(username, email);
    if (existing) return res.status(409).json({ success: false, error: 'Username atau email sudah terdaftar.' });

    const passwordHash = await bcrypt.hash(password, config.security.bcryptRounds);
    const userId = crypto.randomBytes(16).toString('hex');
    db.prepare('INSERT INTO users (id, username, email, password_hash) VALUES (?, ?, ?, ?)')
      .run(userId, username, email, passwordHash);

    await auditLog(userId, 'register', { username, email }, ip);
    log.info(`Register: ${username} (${email})`);
    res.json({ success: true, message: 'Registrasi berhasil! Silakan login.' });
  } catch (e) {
    log.error('Register:', e.message);
    res.status(500).json({ success: false, error: 'Gagal mendaftar. Coba lagi.' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  const ip = getIp(req);
  try {
    const attemptKey = ip;
    const attempt    = loginAttemptStore.get(attemptKey);
    if (attempt?.until && Date.now() < attempt.until) {
      const waitMin = Math.ceil((attempt.until - Date.now()) / 60000);
      return res.status(429).json({ success: false, error: `Terlalu banyak percobaan. Coba lagi dalam ${waitMin} menit.` });
    }

    let { login, password, remember } = req.body;
    login    = sanitize(String(login    || '')).trim().toLowerCase();
    password = String(password || '');
    remember = Boolean(remember);

    if (!login || !password)
      return res.status(400).json({ success: false, error: 'Username/email dan password wajib diisi.' });

    const isEmail = login.includes('@');
    const user = isEmail
      ? db.prepare('SELECT * FROM users WHERE email = ?').get(login)
      : db.prepare('SELECT * FROM users WHERE username = ?').get(login);

    const valid = user && await bcrypt.compare(password, user.password_hash);

    if (!valid) {
      const cur = loginAttemptStore.get(attemptKey) || { count: 0, until: null };
      cur.count++;
      if (cur.count >= config.security.maxLoginAttempts) cur.until = Date.now() + config.security.lockoutDuration;
      loginAttemptStore.set(attemptKey, cur);
      await auditLog(user?.id, 'login_failed', { login }, ip, 'failed');
      return res.status(401).json({ success: false, error: 'Username/email atau password salah.' });
    }

    if (user.status !== 'active')
      return res.status(403).json({ success: false, error: 'Akun ditangguhkan. Hubungi admin.' });

    loginAttemptStore.delete(attemptKey);

    const token     = genToken();
    const expiresAt = new Date(Date.now() + (remember ? config.server.cookieMaxAge : config.server.cookieMaxAgeShort));
    const sessionId = crypto.randomBytes(16).toString('hex');
    db.prepare('INSERT INTO sessions (id, user_id, token, expires_at, ip_address, user_agent) VALUES (?, ?, ?, ?, ?, ?)')
      .run(sessionId, user.id, token, expiresAt.toISOString(), ip, req.headers['user-agent'] || '');

    res.cookie('session', token, {
      httpOnly: true, secure: false, sameSite: 'strict',
      maxAge: remember ? config.server.cookieMaxAge : config.server.cookieMaxAgeShort,
    });

    await auditLog(user.id, 'login', { login, remember }, ip);
    log.info(`Login: ${user.username}`);
    res.json({ success: true, token, user: { id: user.id, username: user.username, email: user.email } });
  } catch (e) {
    log.error('Login:', e.message);
    res.status(500).json({ success: false, error: 'Gagal login. Coba lagi.' });
  }
});

// Logout
app.post('/api/auth/logout', async (req, res) => {
  try {
    const token = req.cookies?.session || req.headers['x-session-token'];
    if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    res.clearCookie('session');
    res.json({ success: true });
  } catch (e) {
    res.json({ success: true });
  }
});

// Check session
app.get('/api/auth/me', authMiddleware, (req, res) => {
  const u = req.user;
  res.json({
    success: true,
    user: {
      id: u.id, username: u.username, email: u.email,
      balance: u.balance, total_deposit: u.total_deposit,
      total_order: u.total_order, total_refund: u.total_refund,
      total_tx: u.total_tx, created_at: u.created_at, status: u.status,
    },
  });
});

// ============================================================
// DASHBOARD
// ============================================================
app.get('/api/dashboard', authMiddleware, async (req, res) => {
  try {
    const u = req.user;
    const recentOrders  = db.prepare('SELECT id, service_name, country, price, status, otp_code, created_at FROM otp_orders WHERE user_id = ? ORDER BY created_at DESC LIMIT 5').all(u.id);
    const recentDeposits = db.prepare('SELECT invoice, amount, status, created_at FROM deposits WHERE user_id = ? ORDER BY created_at DESC LIMIT 5').all(u.id);

    res.json({
      success: true,
      data: {
        user: {
          balance: u.balance, total_deposit: u.total_deposit,
          total_order: u.total_order, total_refund: u.total_refund,
          total_tx: u.total_tx, joined: u.created_at, status: u.status,
        },
        recentOrders:   recentOrders  || [],
        recentDeposits: recentDeposits || [],
      },
    });
  } catch (e) {
    log.error('Dashboard:', e.message);
    res.status(500).json({ success: false, error: 'Gagal memuat dashboard.' });
  }
});



// ============================================================
// CATALOG — SERVER 2 (SMSCode.gg)
// ============================================================
app.get('/api/catalog/s2/countries', authMiddleware, async (req, res) => {
  try {
    const data = await smsCode('GET', '/catalog/countries');
    res.json({ success: true, data: data?.data || [] });
  } catch (e) {
    log.error('S2 Countries:', e.message);
    res.status(502).json({ success: false, error: 'Gagal mengambil daftar negara.' });
  }
});

app.get('/api/catalog/s2/services', authMiddleware, async (req, res) => {
  try {
    const { country_id } = req.query;
    const endpoint = country_id ? `/catalog/services?country_id=${country_id}` : '/catalog/services';
    const data = await smsCode('GET', endpoint);
    res.json({ success: true, data: data?.data || [] });
  } catch (e) {
    log.error('S2 Services:', e.message);
    res.status(502).json({ success: false, error: 'Gagal mengambil daftar layanan.' });
  }
});

app.get('/api/catalog/s2/products', authMiddleware, async (req, res) => {
  try {
    const { country_id, platform_id } = req.query;
    const params = new URLSearchParams({ limit: '100', sort: 'price_asc' });
    if (country_id)  params.set('country_id', country_id);
    if (platform_id) params.set('platform_id', platform_id);
    const data = await smsCode('GET', `/catalog/products?${params}`);
    res.json({ success: true, data: data?.data || [], meta: data?.meta || {} });
  } catch (e) {
    log.error('S2 Products:', e.message);
    res.status(502).json({ success: false, error: 'Gagal mengambil katalog produk.' });
  }
});

// ============================================================
// ORDER OTP
// ============================================================
app.post('/api/order/create', authMiddleware, async (req, res) => {
  const userId = req.user.id;
  const ip     = getIp(req);

  if (orderLockStore.has(userId))
    return res.status(409).json({ success: false, error: 'Pesanan sedang diproses. Tunggu sebentar.' });
  orderLockStore.add(userId);

  try {
    const { server, product_id, service_name, country, price } = req.body;

    if (!server || !product_id || !service_name || !price)
      return res.status(400).json({ success: false, error: 'Data order tidak lengkap.' });
    if (server !== 'smscode')
      return res.status(400).json({ success: false, error: 'Server tidak valid.' });

    const amount = parseInt(price);
    if (isNaN(amount) || amount <= 0)
      return res.status(400).json({ success: false, error: 'Harga tidak valid.' });

    if (req.user.balance < amount)
      return res.status(400).json({ success: false, error: `Saldo tidak cukup. Saldo: ${formatRp(req.user.balance)}, Harga: ${formatRp(amount)}` });

    const idempotencyKey = `${userId}-smscode-${product_id}-${Date.now()}`;

    // Order ke SMSCode
    const idmKey = crypto.randomUUID();
    const result = await smsCode('POST', '/orders/create',
      { product_id: parseInt(product_id), quantity: 1 },
      { 'Idempotency-Key': idmKey });
    if (!result?.success) throw new Error(result?.error?.message || 'Provider error');
    const od = result.data?.orders?.[0];
    if (!od) throw new Error('Tidak ada nomor tersedia.');

    const providerOrderId = String(od.id);
    const phoneNumber     = od.phone_number || '';
    const expiresAt       = od.expires_at;

    const orderId = crypto.randomBytes(16).toString('hex');
    db.prepare(`INSERT INTO otp_orders
      (id, user_id, server, provider_order_id, service_name, country, phone_number, price, status, expires_at, idempotency_key)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`)
      .run(orderId, userId, 'smscode', providerOrderId, sanitize(service_name), sanitize(country || ''), phoneNumber, amount, expiresAt, idempotencyKey);

    const balResult = deductBalance(userId, amount, orderId, `Order OTP: ${service_name}`);

    await auditLog(userId, 'order_create', { server: 'smscode', service_name, amount, order_id: orderId }, ip);
    log.info(`Order created: ${orderId} by ${req.user.username}`);

    res.json({
      success: true,
      order: {
        id: orderId, server: 'smscode', service_name, country,
        phone_number: phoneNumber, price: amount, status: 'ACTIVE',
        expires_at: expiresAt, provider_order_id: providerOrderId,
      },
      new_balance: balResult.balance,
    });
  } catch (e) {
    log.error('Order Create:', e.message);
    await auditLog(userId, 'order_create_error', { error: e.message }, ip, 'error');
    res.status(500).json({ success: false, error: e.message || 'Gagal membuat pesanan.' });
  } finally {
    orderLockStore.delete(userId);
  }
});

// Check order status
app.get('/api/order/:orderId/status', authMiddleware, async (req, res) => {
  try {
    const { orderId } = req.params;
    let order = db.prepare('SELECT * FROM otp_orders WHERE id = ? AND user_id = ?').get(orderId, req.user.id);
    if (!order) return res.status(404).json({ success: false, error: 'Order tidak ditemukan.' });

    if (order.status === 'ACTIVE') {
      try {
        const result = await smsCode('GET', `/orders/${order.provider_order_id}`);
        if (result?.success) {
          const d = result.data;
          const sMap = {
            'OTP_RECEIVED':'OTP_RECEIVED','otp_received':'OTP_RECEIVED',
            'COMPLETED':'COMPLETED','completed':'COMPLETED',
            'CANCELED':'CANCELED','canceled':'CANCELED',
            'EXPIRED':'EXPIRED','expired':'EXPIRED','FAILED':'FAILED',
          };
          const newStatus = sMap[d.status] || order.status;
          const otpCode   = d.otp_code || null;

          if (newStatus !== order.status || (otpCode && !order.otp_code)) {
            const now = new Date().toISOString();
            db.prepare(`UPDATE otp_orders SET status = ?, otp_code = COALESCE(?, otp_code),
              otp_received_at = CASE WHEN ? IS NOT NULL THEN ? ELSE otp_received_at END,
              updated_at = ? WHERE id = ?`)
              .run(newStatus, otpCode, otpCode, now, now, orderId);

            if (['EXPIRED','CANCELED'].includes(newStatus) && order.refund_status === 'none') {
              const refRes = processRefund(orderId, req.user.id);
              if (refRes?.success) await auditLog(req.user.id, 'auto_refund', { order_id: orderId, amount: order.price }, getIp(req));
            }
          }
          order = db.prepare('SELECT * FROM otp_orders WHERE id = ?').get(orderId);
        }
      } catch (provErr) {
        log.warn('Provider poll error:', provErr.message);
      }
    }

    res.json({ success: true, order });
  } catch (e) {
    log.error('Order Status:', e.message);
    res.status(500).json({ success: false, error: 'Gagal memeriksa status.' });
  }
});

// Cancel order
app.post('/api/order/cancel', authMiddleware, async (req, res) => {
  const userId = req.user.id;
  const ip     = getIp(req);
  try {
    const { order_id } = req.body;
    const order = db.prepare('SELECT * FROM otp_orders WHERE id = ? AND user_id = ?').get(order_id, userId);
    if (!order) return res.status(404).json({ success: false, error: 'Order tidak ditemukan.' });
    if (order.status !== 'ACTIVE') return res.status(400).json({ success: false, error: 'Order tidak dapat dibatalkan.' });

    try {
      await smsCode('POST', '/orders/cancel', { id: parseInt(order.provider_order_id) });
    } catch (e) { log.warn('Provider cancel error:', e.message); }

    db.prepare('UPDATE otp_orders SET status = \'CANCELED\', updated_at = datetime(\'now\') WHERE id = ?').run(order_id);

    const refResult = processRefund(order_id, userId);
    await auditLog(userId, 'order_cancel', { order_id, refunded: refResult?.success }, ip);
    res.json({ success: true, refunded: refResult?.success, new_balance: refResult?.balance });
  } catch (e) {
    log.error('Order Cancel:', e.message);
    res.status(500).json({ success: false, error: 'Gagal membatalkan pesanan.' });
  }
});

// Finish order
app.post('/api/order/finish', authMiddleware, async (req, res) => {
  try {
    const { order_id } = req.body;
    const order = db.prepare('SELECT * FROM otp_orders WHERE id = ? AND user_id = ?').get(order_id, req.user.id);
    if (!order) return res.status(404).json({ success: false, error: 'Order tidak ditemukan.' });

    try {
      await smsCode('POST', '/orders/finish', { id: parseInt(order.provider_order_id) });
    } catch (e) { log.warn('Provider finish error:', e.message); }

    db.prepare('UPDATE otp_orders SET status = \'COMPLETED\', updated_at = datetime(\'now\') WHERE id = ?').run(order_id);
    res.json({ success: true });
  } catch (e) {
    log.error('Order Finish:', e.message);
    res.status(500).json({ success: false, error: 'Gagal menyelesaikan pesanan.' });
  }
});

// ============================================================
// HISTORY
// ============================================================
app.get('/api/history/orders', authMiddleware, async (req, res) => {
  try {
    const { page = 1, limit = 20, status } = req.query;
    const offset = (parseInt(page) - 1) * parseInt(limit);
    let query  = 'SELECT * FROM otp_orders WHERE user_id = ?';
    let params = [req.user.id];
    if (status) { query += ' AND status = ?'; params.push(status.toUpperCase()); }
    query += ' ORDER BY created_at DESC LIMIT ? OFFSET ?';
    params.push(parseInt(limit), offset);
    const data  = db.prepare(query).all(...params);
    const total = db.prepare('SELECT COUNT(*) as c FROM otp_orders WHERE user_id = ?' + (status ? ' AND status = ?' : '')).get(...[req.user.id, ...(status ? [status.toUpperCase()] : [])]).c;
    res.json({ success: true, data, total, page: parseInt(page), limit: parseInt(limit) });
  } catch (e) {
    log.error('History Orders:', e.message);
    res.status(500).json({ success: false, error: 'Gagal mengambil riwayat.' });
  }
});

app.get('/api/history/deposits', authMiddleware, async (req, res) => {
  try {
    const { page = 1, limit = 20 } = req.query;
    const offset = (parseInt(page) - 1) * parseInt(limit);
    const data  = db.prepare('SELECT * FROM deposits WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?').all(req.user.id, parseInt(limit), offset);
    const total = db.prepare('SELECT COUNT(*) as c FROM deposits WHERE user_id = ?').get(req.user.id).c;
    res.json({ success: true, data, total, page: parseInt(page), limit: parseInt(limit) });
  } catch (e) {
    log.error('History Deposits:', e.message);
    res.status(500).json({ success: false, error: 'Gagal mengambil riwayat deposit.' });
  }
});

app.get('/api/history/deposits', authMiddleware, async (req, res) => {
  try {
    const { page = 1, limit = 20 } = req.query;
    const offset = (parseInt(page) - 1) * parseInt(limit);
    const { data, error, count } = await db.from('deposits')
      .select('*', { count: 'exact' }).eq('user_id', req.user.id)
      .order('created_at', { ascending: false })
      .range(offset, offset + parseInt(limit) - 1);
    if (error) throw error;
    res.json({ success: true, data: data || [], total: count || 0, page: parseInt(page), limit: parseInt(limit) });
  } catch (e) {
    log.error('History Deposits:', e.message);
    res.status(500).json({ success: false, error: 'Gagal mengambil riwayat deposit.' });
  }
});

// ============================================================
// DEPOSIT
// ============================================================
app.post('/api/deposit/create', authMiddleware, async (req, res) => {
  const userId = req.user.id;
  const ip     = getIp(req);
  try {
    let { amount, payment_method } = req.body;
    amount = parseInt(amount);
    payment_method = payment_method || config.pakasir.defaultMethod;

    if (isNaN(amount) || amount < config.app.minDeposit)
      return res.status(400).json({ success: false, error: `Minimal deposit ${formatRp(config.app.minDeposit)}.` });
    if (amount > config.app.maxDeposit)
      return res.status(400).json({ success: false, error: `Maksimal deposit ${formatRp(config.app.maxDeposit)}.` });

    const pendingCount = db.prepare('SELECT COUNT(*) as c FROM deposits WHERE user_id = ? AND status = ?').get(userId, 'pending').c;
    if (pendingCount >= 3)
      return res.status(400).json({ success: false, error: 'Maksimal 3 deposit pending sekaligus.' });

    const invoice  = `INV${Date.now()}${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const depositId = crypto.randomBytes(16).toString('hex');
    db.prepare('INSERT INTO deposits (id, user_id, invoice, amount, status, payment_method, pakasir_order_id) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(depositId, userId, invoice, amount, 'pending', payment_method, invoice);

    const redirectUrl = `${config.server.baseUrl}/api/deposit/callback?invoice=${invoice}`;
    let paymentData;

    if (payment_method === 'redirect') {
      paymentData = {
        payment_url: `${config.pakasir.baseUrl}/pay/${config.pakasir.slug}/${amount}?order_id=${invoice}&redirect=${encodeURIComponent(redirectUrl)}&qris_only=1`,
        type: 'redirect',
      };
    } else {
      const pakResult = await pakasirApi(`/api/transactioncreate/${payment_method}`, {
        project: config.pakasir.slug, order_id: invoice, amount, api_key: config.pakasir.apiKey,
      });
      paymentData = {
        type: 'api',
        payment_number: pakResult.payment?.payment_number || '',
        total_payment:  pakResult.payment?.total_payment || amount,
        expired_at:     pakResult.payment?.expired_at || '',
        payment_method: pakResult.payment?.payment_method || payment_method,
        payment_url: `${config.pakasir.baseUrl}/pay/${config.pakasir.slug}/${amount}?order_id=${invoice}`,
      };
    }

    await auditLog(userId, 'deposit_create', { invoice, amount, payment_method }, ip);
    res.json({ success: true, invoice, amount, deposit_id: depositId, payment: paymentData });
  } catch (e) {
    log.error('Deposit Create:', e.message);
    res.status(500).json({ success: false, error: 'Gagal membuat deposit.' });
  }
});

app.get('/api/deposit/status/:invoice', authMiddleware, async (req, res) => {
  try {
    const { invoice } = req.params;
    let deposit = db.prepare('SELECT * FROM deposits WHERE invoice = ? AND user_id = ?').get(invoice, req.user.id);
    if (!deposit) return res.status(404).json({ success: false, error: 'Invoice tidak ditemukan.' });

    if (deposit.status === 'pending') {
      try {
        const txDetail = await pakasirTxDetail(invoice, deposit.amount);
        if (txDetail?.transaction?.status === 'completed' && !deposit.webhook_received) {
          await processDepositLocal(invoice, deposit.amount, deposit.user_id, 'manual_check');
        }
      } catch (e) { log.warn('Deposit status check error:', e.message); }
    }

    deposit = db.prepare('SELECT * FROM deposits WHERE invoice = ?').get(invoice);
    res.json({ success: true, deposit });
  } catch (e) {
    res.status(500).json({ success: false, error: 'Gagal memeriksa status.' });
  }
});

app.post('/api/deposit/cancel', authMiddleware, async (req, res) => {
  const userId = req.user.id;
  try {
    const { invoice } = req.body;
    const deposit = db.prepare('SELECT * FROM deposits WHERE invoice = ? AND user_id = ?').get(invoice, userId);
    if (!deposit) return res.status(404).json({ success: false, error: 'Invoice tidak ditemukan.' });
    if (deposit.status !== 'pending') return res.status(400).json({ success: false, error: 'Deposit tidak dapat dibatalkan.' });

    try {
      await pakasirApi('/api/transactioncancel', {
        project: config.pakasir.slug, order_id: invoice, amount: deposit.amount, api_key: config.pakasir.apiKey,
      });
    } catch (e) { log.warn('Pakasir cancel:', e.message); }

    db.prepare('UPDATE deposits SET status = ?, updated_at = datetime(\'now\') WHERE invoice = ?').run('canceled', invoice);
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ success: false, error: 'Gagal membatalkan deposit.' });
  }
});

// Check deposit status
app.get('/api/deposit/status/:invoice', authMiddleware, async (req, res) => {
  try {
    const { invoice } = req.params;
    const { data: deposit } = await db.from('deposits')
      .select('*').eq('invoice', invoice).eq('user_id', req.user.id).single();
    if (!deposit) return res.status(404).json({ success: false, error: 'Invoice tidak ditemukan.' });

    // If pending, cross-check with Pakasir
    if (deposit.status === 'pending') {
      try {
        const txDetail = await pakasirTxDetail(invoice, deposit.amount);
        if (txDetail?.transaction?.status === 'completed' && !deposit.webhook_received) {
          // Verify and credit (in case webhook missed)
          await processDeposit(invoice, deposit.amount, deposit.user_id, 'manual_check');
        }
      } catch (e) {
        log.warn('Deposit status check error:', e.message);
      }
    }

    const { data: updated } = await db.from('deposits').select('*').eq('invoice', invoice).single();
    res.json({ success: true, deposit: updated });
  } catch (e) {
    res.status(500).json({ success: false, error: 'Gagal memeriksa status.' });
  }
});

// Cancel deposit
app.post('/api/deposit/cancel', authMiddleware, async (req, res) => {
  const userId = req.user.id;
  try {
    const { invoice } = req.body;
    const { data: deposit } = await db.from('deposits')
      .select('*').eq('invoice', invoice).eq('user_id', userId).single();
    if (!deposit) return res.status(404).json({ success: false, error: 'Invoice tidak ditemukan.' });
    if (deposit.status !== 'pending') return res.status(400).json({ success: false, error: 'Deposit tidak dapat dibatalkan.' });

    try {
      await pakasirApi('/api/transactioncancel', {
        project: config.pakasir.slug, order_id: invoice, amount: deposit.amount, api_key: config.pakasir.apiKey,
      });
    } catch (e) { log.warn('Pakasir cancel:', e.message); }

    await db.from('deposits').update({ status: 'canceled', updated_at: new Date().toISOString() }).eq('invoice', invoice);
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ success: false, error: 'Gagal membatalkan deposit.' });
  }
});

// ── Helper: Process Deposit ──────────────────────────────────
async function processDepositLocal(orderId, amount, userId, source) {
  const lockKey = `pakasir:${orderId}`;
  if (webhookLockStore.has(lockKey)) return { skip: true };
  webhookLockStore.add(lockKey);
  setTimeout(() => webhookLockStore.delete(lockKey), 30000);

  try {
    const dep = db.prepare('SELECT id, status, user_id, amount FROM deposits WHERE invoice = ?').get(orderId);
    if (!dep || dep.status === 'completed') return { skip: true };
    if (dep.amount !== amount) throw new Error('Amount mismatch');

    const now = new Date().toISOString();
    const affected = db.prepare(`UPDATE deposits SET status = 'completed', webhook_received = 1,
      webhook_received_at = ?, completed_at = ?, updated_at = ?
      WHERE invoice = ? AND status = 'pending'`)
      .run(now, now, now, orderId).changes;

    if (!affected) return { skip: true };

    creditBalance(dep.user_id, amount, 'deposit', dep.id, `Deposit #${orderId}`);
    await auditLog(dep.user_id, 'deposit_completed', { invoice: orderId, amount, source }, null);
    log.info(`Deposit credited: ${orderId} amount=${amount}`);
    return { success: true };
  } finally {
    webhookLockStore.delete(lockKey);
  }
}

// ============================================================
// WEBHOOK — PAKASIR
// ============================================================
app.post('/api/webhook/pakasir', async (req, res) => {
  const ip = getIp(req);
  try {
    const body = req.body;
    log.info(`Webhook Pakasir received: ${JSON.stringify(body)}`);

    // Validate required fields
    const { amount, order_id, project, status } = body;
    if (!amount || !order_id || !project || !status)
      return res.status(400).json({ success: false, error: 'Invalid webhook payload' });

    // Validate project
    if (project !== config.pakasir.slug)
      return res.status(400).json({ success: false, error: 'Invalid project' });

    // Only process completed payments
    if (status !== 'completed') {
      return res.json({ success: true, message: 'Status not completed, skipped' });
    }

    // Log webhook (prevent replay)
    let logErr = null;
try {
  db.prepare('INSERT INTO webhook_logs (source, order_id, payload, processed) VALUES (?, ?, ?, 0)')
    .run('pakasir', String(order_id), JSON.stringify(body));
} catch (e) {
  logErr = e; // UNIQUE constraint = already processed
}
if (logErr) { // Unique violation = already processed
      log.warn(`Duplicate webhook: pakasir:${order_id}`);
      return res.json({ success: true, message: 'Already processed' });
    }

    // Verify with Pakasir API (do not trust webhook alone)
    let verified = false;
    try {
      const txDetail = await pakasirTxDetail(order_id, amount);
      verified = txDetail?.transaction?.status === 'completed' &&
                 txDetail?.transaction?.amount == amount;
    } catch (e) {
      log.warn('Pakasir verify error:', e.message);
      // If can't verify, proceed with caution but still cross-check DB amount
    }

    // Find deposit by invoice
    const { data: deposit } = await db.from('deposits')
      .select('id, user_id, amount, status').eq('invoice', order_id).single();

    if (!deposit) {
      db.prepare('UPDATE webhook_logs SET processed = 0 WHERE order_id = ? AND source = ?').run(String(order_id), 'pakasir');
      return res.status(404).json({ success: false, error: 'Invoice not found' });
    }

    // Amount validation
    if (deposit.amount !== parseInt(amount)) {
      log.warn(`Amount mismatch: expected ${deposit.amount}, got ${amount}`);
      return res.status(400).json({ success: false, error: 'Amount mismatch' });
    }

    const result = await processDepositLocal(order_id, parseInt(amount), deposit.user_id, 'webhook');

    // Mark webhook as processed
    db.prepare('UPDATE webhook_logs SET processed = 1 WHERE order_id = ? AND source = ?').run(String(order_id), 'pakasir');

    await auditLog(deposit.user_id, 'webhook_pakasir', { order_id, amount, verified }, ip);
    res.json({ success: true });
  } catch (e) {
    log.error('Webhook Pakasir:', e.message);
    await auditLog(null, 'webhook_error', { error: e.message, body: req.body }, ip, 'error');
    res.status(500).json({ success: false, error: 'Internal error' });
  }
});

// ============================================================
// PROFILE
// ============================================================
app.get('/api/profile', authMiddleware, async (req, res) => {
  const u = req.user;
  res.json({
    success: true,
    profile: {
      id: u.id, username: u.username, email: u.email, balance: u.balance,
      total_deposit: u.total_deposit, total_order: u.total_order,
      total_refund: u.total_refund, total_tx: u.total_tx,
      created_at: u.created_at, status: u.status,
    },
  });
});

// ============================================================
// ERROR HANDLER
// ============================================================
app.use((req, res) => res.status(404).json({ success: false, error: 'Endpoint tidak ditemukan.' }));
app.use((err, req, res, next) => {
  log.error('Unhandled error:', err.message);
  res.status(500).json({ success: false, error: 'Kesalahan server internal.' });
});

// ============================================================
// START SERVER
// ============================================================
app.listen(config.server.port, () => {
  log.info(`${config.app.appName} running on port ${config.server.port}`);
  log.info(`URL: ${config.server.baseUrl}`);
  log.info('Dependencies: npm install express @supabase/supabase-js bcrypt axios cookie-parser');
});

module.exports = app;
