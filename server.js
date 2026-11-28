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
try { db.exec("ALTER TABLE files ADD COLUMN project_id INTEGER"); } catch {}
db.exec(`
CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS blocks(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, number TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id, number));
CREATE TABLE IF NOT EXISTS file_blocks(file_id INTEGER NOT NULL, block_id INTEGER NOT NULL, PRIMARY KEY(file_id, block_id));
CREATE TABLE IF NOT EXISTS dm(id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL, recipient_id INTEGER NOT NULL, body TEXT NOT NULL DEFAULT '', stored TEXT, original TEXT, mime TEXT, size INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX IF NOT EXISTS dm_pair ON dm(sender_id, recipient_id);
CREATE TABLE IF NOT EXISTS dm_read(user_id INTEGER NOT NULL, other_id INTEGER NOT NULL, last_id INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(user_id, other_id));
`);
for (const n of ['LDF', 'LDG']) db.prepare('INSERT OR IGNORE INTO projects(name) VALUES(?)').run(n);
const APP_VERSION = '1.3';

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
app.get('/api/users', auth, (req, res) => {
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

// ---- projects & blocks ----
app.get('/api/projects', auth, (req, res) => {
  res.json(db.prepare('SELECT p.id,p.name,(SELECT COUNT(*) FROM blocks b WHERE b.project_id=p.id) blocks FROM projects p ORDER BY p.id').all());
});
app.post('/api/projects', auth, adminOnly, (req, res) => {
  const name = String((req.body || {}).name || '').trim().slice(0, 60);
  if (!name) return res.status(400).json({ error: 'اكتب اسم المشروع' });
  try { res.json({ id: Number(db.prepare('INSERT INTO projects(name) VALUES(?)').run(name).lastInsertRowid) }); }
  catch { res.status(409).json({ error: 'المشروع ده موجود' }); }
});
app.put('/api/projects/:id', auth, adminOnly, (req, res) => {
  const name = String((req.body || {}).name || '').trim().slice(0, 60);
  if (!name) return res.status(400).json({ error: 'اكتب اسم المشروع' });
  try { db.prepare('UPDATE projects SET name=? WHERE id=?').run(name, +req.params.id); res.json({ ok: true }); }
  catch { res.status(409).json({ error: 'المشروع ده موجود' }); }
});
const delFileRow = f => { fs.rm(path.join(UPLOADS, f.stored), () => {}); db.prepare('DELETE FROM file_blocks WHERE file_id=?').run(f.id); db.prepare('DELETE FROM files WHERE id=?').run(f.id); };
app.delete('/api/projects/:id', auth, superOnly, (req, res) => {
  const id = +req.params.id;
  for (const f of db.prepare('SELECT * FROM files WHERE project_id=?').all(id)) delFileRow(f);
  db.prepare('DELETE FROM blocks WHERE project_id=?').run(id);
  db.prepare('DELETE FROM projects WHERE id=?').run(id);
  res.json({ ok: true });
});
// Parse "1-120", "1,2,5-8,12A" into a list of block numbers.
function parseNumbers(spec) {
  const out = [];
  for (const part of String(spec || '').split(/[,\u060c\s]+/).filter(Boolean)) {
    const m = part.match(/^(\d{1,5})\s*[-\u2013]\s*(\d{1,5})$/);
    if (m) { let a = +m[1], b = +m[2]; if (a > b) [a, b] = [b, a]; for (let i = a; i <= b && out.length < 1000; i++) out.push(String(i)); }
    else if (/^[\w\u0600-\u06FF.\-]{1,12}$/.test(part)) out.push(part);
  }
  return [...new Set(out)].slice(0, 1000);
}
const blockOrder = 'ORDER BY CASE WHEN b.number GLOB \'[0-9]*\' THEN CAST(b.number AS INTEGER) ELSE 999999 END, b.number';
app.get('/api/projects/:id/blocks', auth, (req, res) => {
  const q = '%' + String(req.query.q || '').trim().toLowerCase() + '%';
  res.json(db.prepare(`SELECT b.id,b.number,b.name,(SELECT COUNT(*) FROM file_blocks fb WHERE fb.block_id=b.id) drawings FROM blocks b WHERE b.project_id=? AND (lower(b.number) LIKE ? OR lower(b.name) LIKE ?) ${blockOrder}`).all(+req.params.id, q, q));
});
app.post('/api/projects/:id/blocks', auth, adminOnly, (req, res) => {
  const pid = +req.params.id;
  if (!db.prepare('SELECT 1 FROM projects WHERE id=?').get(pid)) return res.status(404).json({ error: 'المشروع مش موجود' });
  const nums = parseNumbers((req.body || {}).numbers);
  if (!nums.length) return res.status(400).json({ error: 'اكتب رقم البلوك (مثال: 12 أو 1-120 أو 3,5,9)' });
  const name = String((req.body || {}).name || '').trim().slice(0, 80);
  let added = 0;
  for (const n of nums) added += db.prepare('INSERT OR IGNORE INTO blocks(project_id,number,name) VALUES(?,?,?)').run(pid, n, nums.length === 1 ? name : '').changes;
  res.json({ added, skipped: nums.length - added });
});
app.put('/api/blocks/:id', auth, adminOnly, (req, res) => {
  const name = String((req.body || {}).name || '').trim().slice(0, 80);
  db.prepare('UPDATE blocks SET name=? WHERE id=?').run(name, +req.params.id);
  res.json({ ok: true });
});
app.delete('/api/blocks/:id', auth, adminOnly, (req, res) => {
  const id = +req.params.id;
  db.prepare('DELETE FROM file_blocks WHERE block_id=?').run(id);
  db.prepare('DELETE FROM blocks WHERE id=?').run(id);
  res.json({ ok: true });
});
// Drawings of one block (a drawing can belong to many blocks of the same project).
app.get('/api/blocks/:id', auth, (req, res) => {
  const b = db.prepare('SELECT b.id,b.number,b.name,b.project_id,p.name project FROM blocks b JOIN projects p ON p.id=b.project_id WHERE b.id=?').get(+req.params.id);
  if (!b) return res.sendStatus(404);
  const drawings = db.prepare('SELECT f.id,f.original,f.mime,f.size,f.created_at,u.name uploader FROM file_blocks fb JOIN files f ON f.id=fb.file_id JOIN users u ON u.id=f.uploader_id WHERE fb.block_id=? ORDER BY f.id DESC').all(b.id);
  for (const d of drawings) d.blocks = db.prepare('SELECT b.id,b.number FROM file_blocks fb JOIN blocks b ON b.id=fb.block_id WHERE fb.file_id=? ' + blockOrder.replace('ORDER BY', 'ORDER BY')).all(d.id);
  res.json({ block: b, drawings });
});
// Add an existing drawing to more blocks, or remove it from one block.
app.post('/api/files/:id/blocks', auth, adminOnly, (req, res) => {
  const f = db.prepare('SELECT * FROM files WHERE id=?').get(+req.params.id);
  if (!f || !f.project_id) return res.sendStatus(404);
  for (const bid of [].concat((req.body || {}).blocks || []).map(Number)) {
    if (db.prepare('SELECT 1 FROM blocks WHERE id=? AND project_id=?').get(bid, f.project_id)) db.prepare('INSERT OR IGNORE INTO file_blocks(file_id,block_id) VALUES(?,?)').run(f.id, bid);
  }
  res.json({ ok: true });
});
app.delete('/api/files/:id/blocks/:bid', auth, adminOnly, (req, res) => {
  const fid = +req.params.id;
  db.prepare('DELETE FROM file_blocks WHERE file_id=? AND block_id=?').run(fid, +req.params.bid);
  if (!db.prepare('SELECT 1 FROM file_blocks WHERE file_id=?').get(fid)) { const f = db.prepare('SELECT * FROM files WHERE id=?').get(fid); if (f) delFileRow(f); }
  res.json({ ok: true });
});

// ---- files & drawings (any format). Only admins upload; everyone views/downloads. ----
// category 'file': general files. category 'drawing': belongs to a project and one or more of its blocks.
app.get('/api/files', auth, (req, res) => {
  const cat = req.query.category === 'drawing' ? 'drawing' : 'file';
  res.json(db.prepare('SELECT f.id,f.original,f.mime,f.size,f.created_at,f.uploader_id,u.name uploader FROM files f JOIN users u ON u.id=f.uploader_id WHERE f.category=? ORDER BY f.id DESC').all(cat));
});
app.post('/api/files', auth, (req, res, next) => {
  if (!isAdminRole(req.user.role)) return res.status(403).json({ error: 'المشرف بس يقدر يضيف ملفات' });
  if (req.query.category === 'drawing') {
    const pid = +req.query.project;
    const ids = String(req.query.blocks || '').split(',').map(Number).filter(Boolean);
    const ok = ids.filter(id => db.prepare('SELECT 1 FROM blocks WHERE id=? AND project_id=?').get(id, pid));
    if (!pid || !ok.length) return res.status(400).json({ error: 'اختار المشروع ورقم بلوك واحد على الأقل' });
    req.blockIds = ok;
  }
  next();
}, upload.array('files', 20), (req, res) => {
  const cat = req.query.category === 'drawing' ? 'drawing' : 'file';
  for (const f of req.files || []) {
    const r = db.prepare('INSERT INTO files(uploader_id,stored,original,mime,size,category,project_id) VALUES(?,?,?,?,?,?,?)').run(req.user.id, f.filename, fixName(f.originalname), f.mimetype, f.size, cat, cat === 'drawing' ? +req.query.project : null);
    if (cat === 'drawing') for (const bid of req.blockIds) db.prepare('INSERT OR IGNORE INTO file_blocks(file_id,block_id) VALUES(?,?)').run(r.lastInsertRowid, bid);
  }
  res.json({ ok: true });
});
app.get('/api/files/:id/download', auth, (req, res) => {
  const f = db.prepare('SELECT * FROM files WHERE id=?').get(+req.params.id);
  if (!f) return res.sendStatus(404);
  if (req.query.inline) { res.type(f.mime || 'application/octet-stream'); return res.sendFile(path.join(UPLOADS, f.stored)); }
  res.download(path.join(UPLOADS, f.stored), f.original);
});
app.delete('/api/files/:id', auth, adminOnly, (req, res) => {
  const f = db.prepare('SELECT * FROM files WHERE id=?').get(+req.params.id);
  if (!f) return res.sendStatus(404);
  delFileRow(f);
  res.json({ ok: true });
});

// ---- direct messages: anyone to anyone, text + photos + video clips ----
const dmSelect = 'SELECT d.id,d.sender_id,d.recipient_id,d.body,d.original,d.mime,d.size,d.created_at FROM dm d';
app.get('/api/dm', auth, (req, res) => {
  // one row per other user: unread count + last message time (for sorting the user list)
  const me = req.user.id;
  const rows = db.prepare(`SELECT u.id, (SELECT MAX(id) FROM dm WHERE (sender_id=? AND recipient_id=u.id) OR (sender_id=u.id AND recipient_id=?)) last_id,
    (SELECT COUNT(*) FROM dm WHERE sender_id=u.id AND recipient_id=? AND id>COALESCE((SELECT last_id FROM dm_read WHERE user_id=? AND other_id=u.id),0)) unread
    FROM users u WHERE u.id!=?`).all(me, me, me, me, me);
  res.json(rows.filter(r => r.last_id));
});
app.get('/api/dm/:uid', auth, (req, res) => {
  const me = req.user.id, other = +req.params.uid, after = +req.query.after || 0;
  const rows = db.prepare('SELECT * FROM (' + dmSelect + ' WHERE d.id>? AND ((d.sender_id=? AND d.recipient_id=?) OR (d.sender_id=? AND d.recipient_id=?)) ORDER BY d.id DESC LIMIT 200) ORDER BY id').all(after, me, other, other, me);
  if (rows.length) db.prepare('INSERT INTO dm_read(user_id,other_id,last_id) VALUES(?,?,?) ON CONFLICT(user_id,other_id) DO UPDATE SET last_id=MAX(last_id,excluded.last_id)').run(me, other, rows[rows.length - 1].id);
  res.json(rows);
});
app.post('/api/dm/:uid', auth, upload.single('media'), (req, res) => {
  const other = +req.params.uid;
  if (other === req.user.id || !db.prepare('SELECT 1 FROM users WHERE id=?').get(other)) return res.status(400).json({ error: 'المستخدم مش موجود' });
  const body = String(req.body.body || '').trim().slice(0, 4000), f = req.file;
  if (!body && !f) return res.status(400).json({ error: 'الرسالة فاضية' });
  const r = db.prepare('INSERT INTO dm(sender_id,recipient_id,body,stored,original,mime,size) VALUES(?,?,?,?,?,?,?)').run(req.user.id, other, body, f ? f.filename : null, f ? fixName(f.originalname) : null, f ? f.mimetype : null, f ? f.size : null);
  res.json({ id: Number(r.lastInsertRowid) });
});
app.get('/api/dm-media/:id', auth, (req, res) => {
  const m = db.prepare('SELECT * FROM dm WHERE id=?').get(+req.params.id);
  if (!m || !m.stored || (m.sender_id !== req.user.id && m.recipient_id !== req.user.id)) return res.sendStatus(404);
  res.type(m.mime || 'application/octet-stream');
  if (req.query.dl) res.attachment(m.original);
  res.sendFile(path.join(UPLOADS, m.stored));
});

app.get('/api/version', (req, res) => res.json({ server: APP_VERSION }));

app.use((err, req, res, next) => res.status(500).json({ error: err.message }));
app.listen(PORT, '0.0.0.0', () => console.log('Team app server on :' + PORT));
