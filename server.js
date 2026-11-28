// Team app backend: auth, posts (text + photos/videos), files (any format), roles.
const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { DatabaseSync } = require('node:sqlite');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const UPLOADS = path.join(DATA_DIR, 'uploads');
fs.mkdirSync(UPLOADS, { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, 'app.db'));
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL, body TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS post_media(id INTEGER PRIMARY KEY, post_id INTEGER NOT NULL, stored TEXT NOT NULL, original TEXT NOT NULL, mime TEXT, size INTEGER);
CREATE TABLE IF NOT EXISTS chat(id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY, uploader_id INTEGER NOT NULL, stored TEXT NOT NULL, original TEXT NOT NULL, mime TEXT, size INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
`);
try { db.exec("ALTER TABLE files ADD COLUMN category TEXT NOT NULL DEFAULT 'file'"); } catch {}

// JWT secret persisted so logins survive restarts.
const secretFile = path.join(DATA_DIR, 'jwt.secret');
if (!fs.existsSync(secretFile)) fs.writeFileSync(secretFile, crypto.randomBytes(48).toString('hex'));
const SECRET = process.env.JWT_SECRET || fs.readFileSync(secretFile, 'utf8');

// First run: create the admin account.
if (db.prepare('SELECT COUNT(*) c FROM users').get().c === 0) {
  const u = process.env.ADMIN_USER || 'admin';
  const p = process.env.ADMIN_PASS || 'admin123';
  db.prepare('INSERT INTO users(username,name,hash,role) VALUES(?,?,?,?)').run(u, 'المشرف الرئيسي', bcrypt.hashSync(p, 10), 'superadmin');
  console.log(`Created admin user "${u}". Change the password after first login.`);
}

if (!db.prepare("SELECT 1 FROM users WHERE role='superadmin'").get()) db.exec("UPDATE users SET role='superadmin' WHERE id=(SELECT MIN(id) FROM users WHERE role='admin')");
const isAdminRole = r => r === 'admin' || r === 'superadmin';

const app = express();
app.use(cors());
app.use(express.json({ limit: '1mb' }));

const auth = (req, res, next) => {
  const t = (req.headers.authorization || '').replace(/^Bearer /, '') || req.query.token;
  try {
    const p = jwt.verify(t, SECRET);
    const u = db.prepare('SELECT id,username,name,role FROM users WHERE id=?').get(p.id);
    if (!u) return res.status(401).json({ error: 'unauthorized' });
    req.user = u; next();
  } catch { res.status(401).json({ error: 'unauthorized' }); }
};
const adminOnly = (req, res, next) => isAdminRole(req.user.role) ? next() : res.status(403).json({ error: 'admin only' });

const MAX = (parseInt(process.env.MAX_UPLOAD_MB) || 1024) * 1024 * 1024;
const storage = multer.diskStorage({
  destination: UPLOADS,
  filename: (req, file, cb) => cb(null, crypto.randomBytes(16).toString('hex') + path.extname(file.originalname).slice(0, 12)),
});
const superOnly = (req, res, next) => req.user.role === 'superadmin' ? next() : res.status(403).json({ error: 'المشرف الرئيسي بس' });
const upload = multer({ storage, limits: { fileSize: MAX } });
// Browsers send multipart names as latin1; restore UTF-8 (Arabic file names).
const fixName = n => Buffer.from(n, 'latin1').toString('utf8');

app.get('/api/health', (req, res) => res.json({ ok: true }));

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(String(username || '').trim().toLowerCase());
  if (!u || !bcrypt.compareSync(String(password || ''), u.hash)) return res.status(401).json({ error: 'بيانات الدخول غلط' });
  const token = jwt.sign({ id: u.id }, SECRET, { expiresIn: '180d' });
  res.json({ token, user: { id: u.id, username: u.username, name: u.name, role: u.role } });
});
app.get('/api/me', auth, (req, res) => res.json(req.user));

app.post('/api/password', auth, (req, res) => {
  const { old, next } = req.body || {};
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if (!bcrypt.compareSync(String(old || ''), u.hash)) return res.status(400).json({ error: 'كلمة السر القديمة غلط' });
  if (String(next || '').length < 6) return res.status(400).json({ error: 'كلمة السر لازم 6 حروف على الأقل' });
  db.prepare('UPDATE users SET hash=? WHERE id=?').run(bcrypt.hashSync(next, 10), u.id);
  res.json({ ok: true });
});

// ---- registration: every person who installs the app creates their own unique username ----
app.post('/api/register', (req, res) => {
  const { username, name, password, code } = req.body || {};
  if (process.env.INVITE_CODE && String(code || '') !== process.env.INVITE_CODE) return res.status(403).json({ error: 'كود الدعوة غلط' });
  const un = String(username || '').trim().toLowerCase();
  if (!/^[a-z0-9_.]{3,24}$/.test(un)) return res.status(400).json({ error: 'اسم المستخدم 3 إلى 24 حرف إنجليزي أو أرقام أو _ .' });
  if (!String(name || '').trim() || String(password || '').length < 6) return res.status(400).json({ error: 'اكتب اسمك وكلمة سر 6 حروف على الأقل' });
  try {
    db.prepare('INSERT INTO users(username,name,hash,role) VALUES(?,?,?,?)').run(un, String(name).trim(), bcrypt.hashSync(password, 10), 'member');
  } catch { return res.status(409).json({ error: 'اسم المستخدم ده محجوز، اختار غيره' }); }
  const u = db.prepare('SELECT id,username,name,role FROM users WHERE username=?').get(un);
  res.json({ token: jwt.sign({ id: u.id }, SECRET, { expiresIn: '180d' }), user: u });
});

// ---- users. Everyone signed in can see the list (search by username/name); admins see it to find people; only the super-admin changes roles ----
app.get('/api/users', auth, adminOnly, (req, res) => {
  const q = '%' + String(req.query.q || '').trim().toLowerCase() + '%';
  res.json(db.prepare('SELECT id,username,name,role FROM users WHERE lower(username) LIKE ? OR lower(name) LIKE ? ORDER BY id').all(q, q));
});
app.post('/api/users', auth, superOnly, (req, res) => {
  const { username, name, password, role } = req.body || {};
  const un = String(username || '').trim().toLowerCase();
  if (!un || !name || String(password || '').length < 6) return res.status(400).json({ error: 'اكتب الاسم واسم المستخدم وكلمة سر 6 حروف على الأقل' });
  try {
    db.prepare('INSERT INTO users(username,name,hash,role) VALUES(?,?,?,?)').run(un, String(name).trim(), bcrypt.hashSync(password, 10), role === 'admin' ? 'admin' : 'member');
    res.json({ ok: true });
  } catch { res.status(409).json({ error: 'اسم المستخدم موجود' }); }
});
app.put('/api/users/:id', auth, superOnly, (req, res) => {
  const { role, password, name } = req.body || {};
  const id = +req.params.id;
  if (role) {
    if (id === req.user.id) return res.status(400).json({ error: 'مينفعش تغير صلاحيتك' });
    if (!['member', 'admin'].includes(role)) return res.status(400).json({ error: 'صلاحية غير صحيحة' });
    db.prepare('UPDATE users SET role=? WHERE id=?').run(role, id);
  }
  if (name) db.prepare('UPDATE users SET name=? WHERE id=?').run(String(name).trim(), id);
  if (password) {
    if (String(password).length < 6) return res.status(400).json({ error: 'كلمة السر قصيرة' });
    db.prepare('UPDATE users SET hash=? WHERE id=?').run(bcrypt.hashSync(password, 10), id);
  }
  res.json({ ok: true });
});
app.delete('/api/users/:id', auth, superOnly, (req, res) => {
  const id = +req.params.id;
  if (id === req.user.id) return res.status(400).json({ error: 'مينفعش تمسح نفسك' });
  db.prepare('DELETE FROM users WHERE id=?').run(id);
  res.json({ ok: true });
});

// ---- admins-only chat (one shared room for all admins) ----
app.get('/api/chat', auth, adminOnly, (req, res) => {
  const after = +req.query.after || 0;
  res.json(db.prepare('SELECT * FROM (SELECT c.id,c.body,c.created_at,c.sender_id,u.name sender,u.username FROM chat c JOIN users u ON u.id=c.sender_id WHERE c.id>? ORDER BY c.id DESC LIMIT 200) ORDER BY id').all(after));
});
app.post('/api/chat', auth, adminOnly, (req, res) => {
  const body = String((req.body || {}).body || '').trim().slice(0, 4000);
  if (!body) return res.status(400).json({ error: 'الرسالة فاضية' });
  res.json({ id: Number(db.prepare('INSERT INTO chat(sender_id,body) VALUES(?,?)').run(req.user.id, body).lastInsertRowid) });
});

// ---- posts ----
const postsWithMedia = (rows) => rows.map(p => ({
  ...p,
  media: db.prepare('SELECT id,original,mime,size FROM post_media WHERE post_id=?').all(p.id),
}));
app.get('/api/posts', auth, (req, res) => {
  const rows = db.prepare('SELECT p.id,p.body,p.created_at,u.name author FROM posts p JOIN users u ON u.id=p.author_id ORDER BY p.id DESC LIMIT 100').all();
  res.json(postsWithMedia(rows));
});
app.post('/api/posts', auth, adminOnly, upload.array('media', 20), (req, res) => {
  const body = String(req.body.body || '').trim();
  const files = req.files || [];
  if (!body && !files.length) return res.status(400).json({ error: 'المنشور فاضي' });
  const r = db.prepare('INSERT INTO posts(author_id,body) VALUES(?,?)').run(req.user.id, body);
  for (const f of files) db.prepare('INSERT INTO post_media(post_id,stored,original,mime,size) VALUES(?,?,?,?,?)').run(r.lastInsertRowid, f.filename, fixName(f.originalname), f.mimetype, f.size);
  res.json({ id: Number(r.lastInsertRowid) });
});
app.delete('/api/posts/:id', auth, adminOnly, (req, res) => {
  const id = +req.params.id;
  for (const m of db.prepare('SELECT stored FROM post_media WHERE post_id=?').all(id)) fs.rm(path.join(UPLOADS, m.stored), () => {});
  db.prepare('DELETE FROM post_media WHERE post_id=?').run(id);
  db.prepare('DELETE FROM posts WHERE id=?').run(id);
  res.json({ ok: true });
});
app.get('/api/media/:id', auth, (req, res) => {
  const m = db.prepare('SELECT * FROM post_media WHERE id=?').get(+req.params.id);
  if (!m) return res.sendStatus(404);
  res.type(m.mime || 'application/octet-stream');
  if (req.query.dl) res.attachment(m.original);
  res.sendFile(path.join(UPLOADS, m.stored)); // supports Range requests for video
});

// ---- files & drawings (any format). category 'file': everyone uploads. category 'drawing': only admins upload; everyone views/downloads ----
app.get('/api/files', auth, (req, res) => {
  const cat = req.query.category === 'drawing' ? 'drawing' : 'file';
  res.json(db.prepare('SELECT f.id,f.original,f.mime,f.size,f.created_at,f.uploader_id,u.name uploader FROM files f JOIN users u ON u.id=f.uploader_id WHERE f.category=? ORDER BY f.id DESC').all(cat));
});
app.post('/api/files', auth, (req, res, next) => (req.query.category === 'drawing' && !isAdminRole(req.user.role)) ? res.status(403).json({ error: 'المشرف بس يقدر يضيف رسومات' }) : next(), upload.array('files', 20), (req, res) => {
  const cat = req.query.category === 'drawing' ? 'drawing' : 'file';
  for (const f of req.files || []) db.prepare('INSERT INTO files(uploader_id,stored,original,mime,size,category) VALUES(?,?,?,?,?,?)').run(req.user.id, f.filename, fixName(f.originalname), f.mimetype, f.size, cat);
  res.json({ ok: true });
});
app.get('/api/files/:id/download', auth, (req, res) => {
  const f = db.prepare('SELECT * FROM files WHERE id=?').get(+req.params.id);
  if (!f) return res.sendStatus(404);
  if (req.query.inline) { res.type(f.mime || 'application/octet-stream'); return res.sendFile(path.join(UPLOADS, f.stored)); }
  res.download(path.join(UPLOADS, f.stored), f.original);
});
app.delete('/api/files/:id', auth, (req, res) => {
  const f = db.prepare('SELECT * FROM files WHERE id=?').get(+req.params.id);
  if (!f) return res.sendStatus(404);
  if (!isAdminRole(req.user.role) && (f.category === 'drawing' || f.uploader_id !== req.user.id)) return res.status(403).json({ error: 'مش مسموح' });
  fs.rm(path.join(UPLOADS, f.stored), () => {});
  db.prepare('DELETE FROM files WHERE id=?').run(f.id);
  res.json({ ok: true });
});

app.use((err, req, res, next) => res.status(500).json({ error: err.message }));
app.listen(PORT, '0.0.0.0', () => console.log('Team app server on :' + PORT));
