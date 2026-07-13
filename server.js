// Dokan Backend Server
// د افغانستان د دوکاندارۍ سیستم Backend
// Node.js + Express + SQLite

const express = require('express');
const cors = require('cors');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dokan-secret-change-in-production-' + crypto.randomBytes(16).toString('hex');

// Middleware
app.use(cors());
app.use(express.json({ limit: '50mb' }));

// Initialize SQLite database
const db = new Database(path.join(__dirname, 'dokan.db'));
db.pragma('journal_mode = WAL');

// Create tables
db.exec(`
  CREATE TABLE IF NOT EXISTS shops (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_email TEXT UNIQUE NOT NULL,
    phone TEXT,
    address TEXT,
    currency TEXT DEFAULT 'AFN',
    currency_symbol TEXT DEFAULT '؋',
    usd_rate REAL DEFAULT 70,
    kaldar_rate REAL DEFAULT 1500,
    invoice_prefix TEXT DEFAULT 'INV',
    invoice_footer TEXT DEFAULT 'مننه — بیا راشئ!',
    tax_rate REAL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    name TEXT,
    role TEXT NOT NULL,
    permissions TEXT,
    shop_id TEXT NOT NULL,
    is_main INTEGER DEFAULT 0,
    created_by TEXT,
    status TEXT DEFAULT 'active',
    last_login INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (shop_id) REFERENCES shops(id)
  );

  CREATE TABLE IF NOT EXISTS data_sync (
    shop_id TEXT NOT NULL,
    data_key TEXT NOT NULL,
    data_value TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    updated_by TEXT,
    PRIMARY KEY (shop_id, data_key)
  );

  CREATE INDEX IF NOT EXISTS idx_users_shop ON users(shop_id);
  CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
  CREATE INDEX IF NOT EXISTS idx_sync_shop ON data_sync(shop_id);
`);

// ============== Helper Functions ==============
function uid() { return crypto.randomUUID(); }

function generateToken(user) {
  return jwt.sign(
    { user_id: user.id, shop_id: user.shop_id, role: user.role },
    JWT_SECRET,
    { expiresIn: '30d' }
  );
}

function verifyToken(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'د توکن نشته' });
  }
  try {
    const token = auth.substring(7);
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'ناسم توکن' });
  }
}

function requireShopAccess(req, res, next) {
  const shopId = req.params.shopId || req.body.shop_id;
  if (!shopId) return res.status(400).json({ error: 'د دوکان ID نشته' });
  if (req.user.shop_id !== shopId) {
    return res.status(403).json({ error: 'تاسو د دې دوکان لاسرسی نلرئ' });
  }
  next();
}

// ============== Health Check ==============
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: Date.now(), service: 'dokan-backend' });
});

// ============== Auth Routes ==============

// Register new shop + main user
app.post('/api/auth/register', async (req, res) => {
  try {
    const { shopName, email, password, phone } = req.body;
    if (!shopName || !email || !password) {
      return res.status(400).json({ error: 'ټول معلومات اړین دي' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'پټنوم باید لږ تر لږه ۶ وي' });
    }

    const normalizedEmail = email.toLowerCase().trim();

    // Check duplicate
    const existing = db.prepare('SELECT id FROM shops WHERE owner_email = ?').get(normalizedEmail);
    if (existing) {
      return res.status(400).json({ error: 'دا ایمیل مخکې ثبت شوی' });
    }

    const shopId = uid();
    const userId = uid();
    const now = Date.now();
    const passwordHash = await bcrypt.hash(password, 10);

    // Create shop
    db.prepare(`
      INSERT INTO shops (id, name, owner_email, phone, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(shopId, shopName, normalizedEmail, phone || '', now, now);

    // Create main user
    db.prepare(`
      INSERT INTO users (id, email, password_hash, name, role, shop_id, is_main, status, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, 1, 'active', ?, ?)
    `).run(userId, normalizedEmail, passwordHash, shopName, 'owner', shopId, now, now);

    const token = generateToken({ id: userId, shop_id: shopId, role: 'owner' });
    res.json({
      ok: true,
      token,
      user: { id: userId, email: normalizedEmail, name: shopName, role: 'owner', is_main: true },
      shop: { id: shopId, name: shopName, owner_email: normalizedEmail, phone: phone || '', currency: 'AFN' }
    });
  } catch (e) {
    console.error('Register error:', e);
    res.status(500).json({ error: 'د ثبت تیروستل: ' + e.message });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'ایمیل او پټنوم اړین دي' });
    }

    const normalizedEmail = email.toLowerCase().trim();
    const user = db.prepare(`
      SELECT u.*, s.name as shop_name, s.owner_email as shop_owner_email,
             s.phone as shop_phone, s.address as shop_address, s.currency as shop_currency,
             s.currency_symbol as shop_currency_symbol, s.usd_rate as shop_usd_rate,
             s.kaldar_rate as shop_kaldar_rate, s.invoice_prefix as shop_invoice_prefix,
             s.invoice_footer as shop_invoice_footer, s.tax_rate as shop_tax_rate
      FROM users u
      JOIN shops s ON s.id = u.shop_id
      WHERE u.email = ?
    `).get(normalizedEmail);

    if (!user) return res.status(401).json({ error: 'ایمیل یا پټنوم غلط دی' });

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) return res.status(401).json({ error: 'ایمیل یا پټنوم غلط دی' });

    if (user.status === 'blocked') {
      return res.status(403).json({ error: 'دا اکونټ بند شوی' });
    }

    // Update last_login
    db.prepare('UPDATE users SET last_login = ? WHERE id = ?').run(Date.now(), user.id);

    const token = generateToken(user);
    res.json({
      ok: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        permissions: user.permissions ? JSON.parse(user.permissions) : null,
        is_main: user.is_main === 1,
        shop_id: user.shop_id
      },
      shop: {
        id: user.shop_id,
        name: user.shop_name,
        owner_email: user.shop_owner_email,
        phone: user.shop_phone,
        address: user.shop_address,
        currency: user.shop_currency,
        currency_symbol: user.shop_currency_symbol,
        usd_rate: user.shop_usd_rate,
        kaldar_rate: user.shop_kaldar_rate,
        invoice_prefix: user.shop_invoice_prefix,
        invoice_footer: user.shop_invoice_footer,
        tax_rate: user.shop_tax_rate
      }
    });
  } catch (e) {
    console.error('Login error:', e);
    res.status(500).json({ error: 'د ننوتلو تیروستل: ' + e.message });
  }
});

// Create sub-user
app.post('/api/auth/subuser', verifyToken, async (req, res) => {
  try {
    const { email, password, name, role, permissions } = req.body;
    if (!req.user.is_main && req.user.role !== 'owner') {
      return res.status(403).json({ error: 'یوازې اصلي کاروونکی فرعي جوړولی شي' });
    }
    if (!email || !password) return res.status(400).json({ error: 'ایمیل او پټنوم اړین دي' });
    if (password.length < 6) return res.status(400).json({ error: 'پټنوم باید لږ تر لږه ۶ وي' });

    const normalizedEmail = email.toLowerCase().trim();
    const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
    if (exists) return res.status(400).json({ error: 'دا ایمیل مخکې ثبت شوی' });

    const userId = uid();
    const passwordHash = await bcrypt.hash(password, 10);
    const now = Date.now();

    db.prepare(`
      INSERT INTO users (id, email, password_hash, name, role, permissions, shop_id, is_main, created_by, status, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 'active', ?, ?)
    `).run(
      userId, normalizedEmail, passwordHash, name || normalizedEmail.split('@')[0],
      role || 'cashier', JSON.stringify(permissions || {}),
      req.user.shop_id, req.user.user_id, now, now
    );

    res.json({ ok: true, user: { id: userId, email: normalizedEmail, name, role: role || 'cashier' } });
  } catch (e) {
    console.error('Subuser error:', e);
    res.status(500).json({ error: e.message });
  }
});

// Update user
app.put('/api/auth/user/:userId', verifyToken, async (req, res) => {
  try {
    if (!req.user.is_main && req.user.role !== 'owner') {
      return res.status(403).json({ error: 'اجازه نشته' });
    }
    const { userId } = req.params;
    const updates = req.body;
    const user = db.prepare('SELECT * FROM users WHERE id = ? AND shop_id = ?').get(userId, req.user.shop_id);
    if (!user) return res.status(404).json({ error: 'کاروونکی ونه موندل شو' });

    if (updates.password) {
      updates.password_hash = await bcrypt.hash(updates.password, 10);
      delete updates.password;
    }
    if (updates.permissions) updates.permissions = JSON.stringify(updates.permissions);

    const keys = Object.keys(updates).filter(k => k !== 'id' && k !== 'shop_id');
    if (keys.length === 0) return res.json({ ok: true });

    const setClause = keys.map(k => `${k} = ?`).join(', ');
    const values = keys.map(k => updates[k]);
    db.prepare(`UPDATE users SET ${setClause}, updated_at = ? WHERE id = ?`)
      .run(...values, Date.now(), userId);

    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Delete user
app.delete('/api/auth/user/:userId', verifyToken, async (req, res) => {
  try {
    if (!req.user.is_main && req.user.role !== 'owner') {
      return res.status(403).json({ error: 'اجازه نشته' });
    }
    const { userId } = req.params;
    const user = db.prepare('SELECT * FROM users WHERE id = ? AND shop_id = ?').get(userId, req.user.shop_id);
    if (!user) return res.status(404).json({ error: 'کاروونکی ونه موندل شو' });
    if (user.is_main === 1) return res.status(400).json({ error: 'اصلي یوزر نه حذف کیږي' });

    db.prepare('DELETE FROM users WHERE id = ?').run(userId);
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// List users
app.get('/api/auth/users', verifyToken, async (req, res) => {
  try {
    const users = db.prepare(`
      SELECT id, email, name, role, permissions, is_main, status, created_at, last_login
      FROM users WHERE shop_id = ?
      ORDER BY is_main DESC, created_at ASC
    `).all(req.user.shop_id);
    res.json({
      ok: true,
      users: users.map(u => ({
        ...u,
        is_main: u.is_main === 1,
        permissions: u.permissions ? JSON.parse(u.permissions) : null
      }))
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ============== Shop Settings ==============
app.put('/api/shop/settings', verifyToken, async (req, res) => {
  try {
    if (!req.user.is_main && req.user.role !== 'owner') {
      return res.status(403).json({ error: 'یوازې اصلي کاروونکی' });
    }
    const updates = req.body;
    const keys = Object.keys(updates);
    if (keys.length === 0) return res.json({ ok: true });

    const setClause = keys.map(k => `${k} = ?`).join(', ');
    const values = keys.map(k => updates[k]);
    db.prepare(`UPDATE shops SET ${setClause}, updated_at = ? WHERE id = ?`)
      .run(...values, Date.now(), req.user.shop_id);
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ============== Data Sync ==============

// Push data (sync from client to server)
app.post('/api/sync/push/:shopId', verifyToken, requireShopAccess, (req, res) => {
  try {
    const { shopId } = req.params;
    const { data } = req.body;
    if (!data) return res.status(400).json({ error: 'ډیټا نشته' });

    const stmt = db.prepare(`
      INSERT OR REPLACE INTO data_sync (shop_id, data_key, data_value, updated_at, updated_by)
      VALUES (?, ?, ?, ?, ?)
    `);

    const tx = db.transaction((entries) => {
      const now = Date.now();
      for (const [key, value] of entries) {
        stmt.run(shopId, key, JSON.stringify(value), now, req.user.user_id);
      }
    });

    tx(Object.entries(data));
    res.json({ ok: true, synced_at: Date.now() });
  } catch (e) {
    console.error('Push error:', e);
    res.status(500).json({ error: e.message });
  }
});

// Pull data (sync from server to client)
app.get('/api/sync/pull/:shopId', verifyToken, requireShopAccess, (req, res) => {
  try {
    const { shopId } = req.params;
    const since = parseInt(req.query.since) || 0;

    const rows = db.prepare(`
      SELECT data_key, data_value, updated_at
      FROM data_sync WHERE shop_id = ? AND updated_at > ?
    `).all(shopId, since);

    const data = {};
    let latestUpdate = since;
    for (const row of rows) {
      try {
        data[row.data_key] = JSON.parse(row.data_value);
        if (row.updated_at > latestUpdate) latestUpdate = row.updated_at;
      } catch (e) { console.warn('Parse error for', row.data_key); }
    }

    res.json({ ok: true, data, latest_update: latestUpdate });
  } catch (e) {
    console.error('Pull error:', e);
    res.status(500).json({ error: e.message });
  }
});

// Get all data (full sync)
app.get('/api/sync/all/:shopId', verifyToken, requireShopAccess, (req, res) => {
  try {
    const { shopId } = req.params;
    const rows = db.prepare(`
      SELECT data_key, data_value, updated_at FROM data_sync WHERE shop_id = ?
    `).all(shopId);

    const data = {};
    let latestUpdate = 0;
    for (const row of rows) {
      try {
        data[row.data_key] = JSON.parse(row.data_value);
        if (row.updated_at > latestUpdate) latestUpdate = row.updated_at;
      } catch (e) {}
    }

    res.json({ ok: true, data, latest_update: latestUpdate });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ============== Default Endpoint ==============
app.get('/', (req, res) => {
  res.json({
    name: 'Dokan Backend',
    version: '1.0.0',
    description: 'د افغانستان د دوکاندارۍ سیستم Backend',
    endpoints: [
      'GET  /api/health',
      'POST /api/auth/register',
      'POST /api/auth/login',
      'GET  /api/auth/users',
      'POST /api/auth/subuser',
      'PUT  /api/auth/user/:id',
      'DELETE /api/auth/user/:id',
      'PUT  /api/shop/settings',
      'GET  /api/sync/pull/:shopId',
      'POST /api/sync/push/:shopId',
      'GET  /api/sync/all/:shopId'
    ]
  });
});

// Start server
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Dokan Backend is running on port ${PORT}`);
  console.log(`Health check: http://localhost:${PORT}/api/health`);
});