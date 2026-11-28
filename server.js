'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
const PUBLIC = path.join(ROOT, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const PORT = Number(process.env.PORT || 3000);

function loadEnv() {
  const file = path.join(ROOT, '.env');
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (m && !Object.prototype.hasOwnProperty.call(process.env, m[1])) process.env[m[1]] = m[2].replace(/^['"]|['"]$/g, '');
  }
}
loadEnv();

function initialDB() { return { users: [], tickets: [], topics: [], sessions: [], nextId: 1 }; }
function readDB() {
  try { return JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); }
  catch { const db = initialDB(); writeDB(db); return db; }
}
function writeDB(db) { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2)); }
let db = readDB();
const scrypt = (password, salt) => crypto.scryptSync(password, salt, 64).toString('hex');
const safeEqual = (a, b) => { const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b)); return aa.length === bb.length && crypto.timingSafeEqual(aa, bb); };
const id = () => String(db.nextId++);
const now = () => new Date().toISOString();
const clean = (s, max = 3000) => String(s ?? '').trim().slice(0, max);
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(v => v.trim().split('=').map(decodeURIComponent)).filter(x => x.length === 2));
function currentUser(req) {
  const token = cookies(req).dc_session;
  const session = db.sessions.find(s => s.token === token && Date.parse(s.expiresAt) > Date.now());
  return session ? db.users.find(u => u.id === session.userId) || null : null;
}
function publicUser(u) { return u ? { id: u.id, username: u.username, createdAt: u.createdAt } : null; }
function send(res, status, data, headers = {}) { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers }); res.end(JSON.stringify(data)); }
function fail(res, status, error) { send(res, status, { error }); }
function body(req) { return new Promise((resolve, reject) => { let raw = ''; req.on('data', c => { raw += c; if (raw.length > 1e6) reject(new Error('Слишком большой запрос')); }); req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new Error('Некорректный JSON')); } }); req.on('error', reject); }); }
function requireUser(req, res) { const u = currentUser(req); if (!u) { fail(res, 401, 'Сначала войдите в аккаунт'); return null; } return u; }
function requireAdmin(req, res) { const u = requireUser(req, res); if (!u) return null; if (!u.adminSession) { fail(res, 403, 'Нужен режим администратора'); return null; } return u; }
function updateUserAdmin(userId, value) { const u = db.users.find(x => x.id === userId); if (u) u.adminSession = value; }

async function api(req, res, url) {
  const route = url.pathname;
  if (req.method === 'GET' && route === '/api/status') return send(res, 200, { configured: Boolean(process.env.ADMIN_PASSWORD), app: 'DareCraft Support' });
  if (req.method === 'POST' && route === '/api/register') {
    const b = await body(req); const username = clean(b.username, 24); const password = String(b.password || '');
    if (!/^[\p{L}\p{N}_-]{3,24}$/u.test(username)) return fail(res, 400, 'Имя: 3–24 символа, буквы, цифры, _ или -');
    if (password.length < 8 || password.length > 128) return fail(res, 400, 'Пароль должен содержать от 8 до 128 символов');
    if (db.users.some(u => u.username.toLowerCase() === username.toLowerCase())) return fail(res, 409, 'Это имя уже занято');
    const salt = crypto.randomBytes(16).toString('hex'); const user = { id: id(), username, salt, passwordHash: scrypt(password, salt), createdAt: now(), adminSession: false };
    db.users.push(user); const token = crypto.randomBytes(32).toString('hex'); db.sessions.push({ token, userId: user.id, expiresAt: new Date(Date.now() + 30 * 864e5).toISOString() }); writeDB(db);
    return send(res, 201, { user: publicUser(user) }, { 'Set-Cookie': `dc_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${process.env.NODE_ENV === 'production' ? '; Secure' : ''}` });
  }
  if (req.method === 'POST' && route === '/api/login') {
    const b = await body(req); const username = clean(b.username, 24); const password = String(b.password || '');
    const u = db.users.find(x => x.username.toLowerCase() === username.toLowerCase());
    if (!u || !safeEqual(scrypt(password, u.salt), u.passwordHash)) return fail(res, 401, 'Неверный логин или пароль');
    const token = crypto.randomBytes(32).toString('hex'); db.sessions.push({ token, userId: u.id, expiresAt: new Date(Date.now() + 30 * 864e5).toISOString() }); u.adminSession = false; writeDB(db);
    return send(res, 200, { user: publicUser(u) }, { 'Set-Cookie': `dc_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${process.env.NODE_ENV === 'production' ? '; Secure' : ''}` });
  }
  if (req.method === 'POST' && route === '/api/logout') {
    const token = cookies(req).dc_session; db.sessions = db.sessions.filter(s => s.token !== token); writeDB(db);
    return send(res, 200, { ok: true }, { 'Set-Cookie': `dc_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${process.env.NODE_ENV === 'production' ? '; Secure' : ''}` });
  }
  if (req.method === 'GET' && route === '/api/me') { const u = currentUser(req); return send(res, 200, { user: publicUser(u), admin: Boolean(u?.adminSession) }); }
  if (req.method === 'POST' && route === '/api/admin/unlock') {
    const u = requireUser(req, res); if (!u) return;
    const b = await body(req); const expected = process.env.ADMIN_PASSWORD || '';
    if (!expected) return fail(res, 503, 'Администраторский пароль ещё не настроен на сервере');
    if (!safeEqual(String(b.password || ''), expected)) return fail(res, 401, 'Неверный пароль администратора');
    u.adminSession = true; writeDB(db); return send(res, 200, { admin: true });
  }
  if (req.method === 'POST' && route === '/api/admin/lock') { const u = requireUser(req, res); if (!u) return; u.adminSession = false; writeDB(db); return send(res, 200, { admin: false }); }

  if (req.method === 'GET' && route === '/api/tickets') {
    const u = requireUser(req, res); if (!u) return;
    const items = db.tickets.filter(t => t.visibility === 'public' || t.userId === u.id || u.adminSession).sort((a,b) => b.updatedAt.localeCompare(a.updatedAt));
    return send(res, 200, { tickets: items.map(t => ({ ...t, canView: true })) });
  }
  if (req.method === 'POST' && route === '/api/tickets') {
    const u = requireUser(req, res); if (!u) return;
    const b = await body(req); const title = clean(b.title, 100); const message = clean(b.message, 4000); const visibility = b.visibility === 'public' ? 'public' : 'private';
    if (title.length < 4 || message.length < 8) return fail(res, 400, 'Добавьте заголовок и подробное описание');
    const t = { id: id(), userId: u.id, username: u.username, title, message, visibility, status: 'open', replies: [], createdAt: now(), updatedAt: now() };
    db.tickets.push(t); writeDB(db); return send(res, 201, { ticket: t });
  }
  const ticketMatch = route.match(/^\/api\/tickets\/(\d+)\/reply$/);
  if (req.method === 'POST' && ticketMatch) {
    const u = requireUser(req, res); if (!u) return;
    const t = db.tickets.find(x => x.id === ticketMatch[1]); if (!t) return fail(res, 404, 'Обращение не найдено');
    if (t.visibility === 'private' && t.userId !== u.id && !u.adminSession) return fail(res, 403, 'Это приватное обращение');
    const b = await body(req); const message = clean(b.message, 3000); if (message.length < 2) return fail(res, 400, 'Напишите сообщение');
    t.replies.push({ id: id(), userId: u.id, username: u.username, role: u.adminSession ? 'Разработчик' : 'Игрок', message, createdAt: now() }); t.updatedAt = now(); writeDB(db); return send(res, 201, { ticket: t });
  }
  const ticketStatus = route.match(/^\/api\/tickets\/(\d+)\/status$/);
  if (req.method === 'POST' && ticketStatus) {
    const u = requireAdmin(req, res); if (!u) return;
    const t = db.tickets.find(x => x.id === ticketStatus[1]); if (!t) return fail(res, 404, 'Обращение не найдено');
    const b = await body(req); if (!['open','in_progress','closed'].includes(b.status)) return fail(res, 400, 'Некорректный статус'); t.status = b.status; t.updatedAt = now(); writeDB(db); return send(res, 200, { ticket: t });
  }

  if (req.method === 'GET' && route === '/api/forum') return send(res, 200, { topics: db.topics.slice().sort((a,b) => Number(b.pinned)-Number(a.pinned) || b.updatedAt.localeCompare(a.updatedAt)) });
  if (req.method === 'POST' && route === '/api/forum') {
    const u = requireUser(req, res); if (!u) return;
    const b = await body(req); const title = clean(b.title, 100); const category = clean(b.category, 30); const message = clean(b.message, 4000);
    if (title.length < 4 || message.length < 8) return fail(res, 400, 'Заполните заголовок и текст темы');
    const topic = { id: id(), userId: u.id, username: u.username, title, category: category || 'Обсуждение', message, replies: [], pinned: false, createdAt: now(), updatedAt: now() }; db.topics.push(topic); writeDB(db); return send(res, 201, { topic });
  }
  const forumReply = route.match(/^\/api\/forum\/(\d+)\/reply$/);
  if (req.method === 'POST' && forumReply) {
    const u = requireUser(req, res); if (!u) return;
    const topic = db.topics.find(x => x.id === forumReply[1]); if (!topic) return fail(res, 404, 'Тема не найдена');
    const b = await body(req); const message = clean(b.message, 3000); if (message.length < 2) return fail(res, 400, 'Напишите ответ');
    topic.replies.push({ id: id(), userId: u.id, username: u.username, role: u.adminSession ? 'Разработчик' : 'Игрок', message, createdAt: now() }); topic.updatedAt = now(); writeDB(db); return send(res, 201, { topic });
  }
  const forumPin = route.match(/^\/api\/forum\/(\d+)\/pin$/);
  if (req.method === 'POST' && forumPin) {
    const u = requireAdmin(req, res); if (!u) return;
    const topic = db.topics.find(x => x.id === forumPin[1]); if (!topic) return fail(res, 404, 'Тема не найдена'); topic.pinned = !topic.pinned; writeDB(db); return send(res, 200, { topic });
  }
  if (req.method === 'GET' && route === '/api/admin/overview') {
    const u = requireAdmin(req, res); if (!u) return;
    return send(res, 200, { users: db.users.map(publicUser), tickets: db.tickets, topics: db.topics, stats: { users: db.users.length, tickets: db.tickets.length, openTickets: db.tickets.filter(t => t.status !== 'closed').length, topics: db.topics.length } });
  }
  return fail(res, 404, 'Маршрут не найден');
}

const mime = { '.html':'text/html; charset=utf-8', '.css':'text/css; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.svg':'image/svg+xml', '.png':'image/png', '.ico':'image/x-icon' };
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    let pathname = decodeURIComponent(url.pathname); if (pathname === '/') pathname = '/index.html';
    const file = path.normalize(path.join(PUBLIC, pathname));
    if (!file.startsWith(PUBLIC + path.sep) && file !== path.join(PUBLIC, 'index.html')) return fail(res, 403, 'Forbidden');
    fs.readFile(file, (err, data) => { if (err) return fail(res, 404, 'Not found'); res.writeHead(200, { 'Content-Type': mime[path.extname(file)] || 'application/octet-stream', 'X-Content-Type-Options':'nosniff', 'Referrer-Policy':'same-origin' }); res.end(data); });
  } catch (e) { fail(res, 400, e.message || 'Ошибка запроса'); }
});
server.listen(PORT, '0.0.0.0', () => console.log(`DareCraft Support запущен: http://localhost:${PORT}`));
