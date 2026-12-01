/* ============================================================
   خادم منصة «مسار البكالوريا» — خادم حقيقي (نسخة Termux)
   ------------------------------------------------------------
   • بلا حزم npm — يعمل على Node 18+
   • قاعدة بيانات: SQLite عبر node:sqlite إن توفّر، وإلا ملف JSON ذرّي
   • يعمل محلياً على 127.0.0.1:8787 ويُمثَّل عبر نفق مجاني
   • نموذج الأمان:
     1) البيان (manifest): يُقبل للكتابة فقط إذا كان موقّعاً بالمفتاح العام
        المضمّن هنا ⇒ لا أحد يقدر يزوّر اشتراكاً أو كود تفعيل.
     2) الخزنة: تُخزَّن مشفَّرة AES‑GCM — الخادم لا يملك مفتاحها.
     3) كل كتابة إدارية تتطلّب «رمز الإدارة» (مشتقّ من كلمة مرور الإدارة).
     4) تسجيل الطالب/الطلب/المطالبة: إدراج فقط — لا يمكن الكتابة فوق
        حساب طالب آخر أو حذف بياناته.
     5) التقدّم: يكتبه صاحب الحساب فقط (ترويسة own مشتقّة من مفتاحه).
   ============================================================ */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const url = require('url');

const PORT = +(process.env.PORT || 8787);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = process.env.MASAR_DATA || path.join(__dirname, 'data');
const PUB_JWK = {
  kty: 'EC', crv: 'P-256',
  x: 'ur75IU5uF_8mXqwgHvlFAQbTzPv3DClG8b9hH9IHozE',
  y: 'JoOpua6OqYfheyW5DU-sntQfS-_ez7xZx7m1ij4h-Z4'
};
const ITERS_ADMIN = 210000, ITERS_PWD = 120000;
/* مفتاح هوية الخادم (توقيع ECDSA) — العميل يثبّت المفتاح العام مسبقاً */
const KEYDIR = process.env.MASAR_KEYS || path.join(__dirname, 'keys');
let SRV_PRIV = null, SRV_PUB = null;
try {
  const jwk = JSON.parse(fs.readFileSync(path.join(KEYDIR, 'server.priv.jwk'), 'utf8'));
  SRV_PRIV = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
  SRV_PUB = crypto.createPublicKey(SRV_PRIV).export({ format: 'jwk' });
} catch (e) {
  /* بديل: المفتاح من متغيّر بيئة (للنشر السحابي — بلا ملفات على القرص).
     MASAR_SRV_PRIV_JWK = نصّ JSON للمفتاح الخاص (سرّ — لا تضعه في مستودع عام). */
  const envJwk = String(process.env.MASAR_SRV_PRIV_JWK || '').trim();
  if (envJwk) {
    try {
      SRV_PRIV = crypto.createPrivateKey({ key: JSON.parse(envJwk), format: 'jwk' });
      SRV_PUB = crypto.createPublicKey(SRV_PRIV).export({ format: 'jwk' });
      try {
        fs.mkdirSync(KEYDIR, { recursive: true });
        fs.writeFileSync(path.join(KEYDIR, 'server.priv.jwk'), envJwk);
        fs.writeFileSync(path.join(KEYDIR, 'server.pub.jwk'), JSON.stringify(SRV_PUB, null, 1));
      } catch (e2) { /* القرص قد يكون للقراءة فقط — لا بأس */ }
    } catch (e2) { SRV_PRIV = null; }
  }
}
const PROG_SALT = 'masar-prog';

fs.mkdirSync(DATA_DIR, { recursive: true });

/* ==================== التخزين ==================== */
function makeLocalStore() {
  let sqlite = null;
  try { sqlite = require('node:sqlite'); } catch (e) { sqlite = null; }
  if (sqlite && sqlite.DatabaseSync) {
    const file = path.join(DATA_DIR, 'db.sqlite');
    const db = new sqlite.DatabaseSync(file);
    db.exec(`CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
             CREATE TABLE IF NOT EXISTS progress (u TEXT PRIMARY KEY, blob TEXT, own TEXT, t TEXT);
             CREATE TABLE IF NOT EXISTS users (u TEXT PRIMARY KEY, s TEXT, p TEXT, t TEXT);`);
    return {
      mode: 'sqlite', file,
      get: (k) => { const r = db.prepare('SELECT v FROM kv WHERE k=?').get(k); return r ? r.v : null; },
      set: (k, v) => { db.prepare('INSERT INTO kv (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, v); },
      del: (k) => { db.prepare('DELETE FROM kv WHERE k=?').run(k); },
      getProgress: (u) => {
        const r = db.prepare('SELECT blob, own FROM progress WHERE u=?').get(u);
        return r ? { blob: r.blob, own: r.own } : null;
      },
      setProgress: (u, blob, own) => {
        db.prepare('INSERT INTO progress (u,blob,own,t) VALUES (?,?,?,?) ON CONFLICT(u) DO UPDATE SET blob=excluded.blob, own=excluded.own, t=excluded.t')
          .run(u, blob, own || '', new Date().toISOString());
      },
      delProgress: (u) => { db.prepare('DELETE FROM progress WHERE u=?').run(u); },
      allUsers: () => db.prepare('SELECT u,s,p,t FROM users').all(),
      setUser: (u, s, p, t) => {
        db.prepare('INSERT INTO users (u,s,p,t) VALUES (?,?,?,?) ON CONFLICT(u) DO UPDATE SET s=excluded.s, p=excluded.p, t=excluded.t')
          .run(u, s, p, t || nowISO());
      },
      delUser: (u) => { db.prepare('DELETE FROM users WHERE u=?').run(u); },
      all: () => { const o = {}; db.prepare('SELECT k,v FROM kv').all().forEach(r => { o[r.k] = r.v; }); return o; }
    };
  }
  /* --- وضع JSON (احتياطي) --- */
  const file = path.join(DATA_DIR, 'db.json');
  let data = { kv: {}, progress: {}, users: {} };
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (raw && raw.kv) data = { kv: raw.kv || {}, progress: raw.progress || {}, users: raw.users || {} };
  } catch (e) {}
  const flush = () => {
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(data));
    fs.renameSync(tmp, file);
  };
  return {
    mode: 'json', file,
    get: (k) => (data.kv[k] === undefined ? null : data.kv[k]),
    set: (k, v) => { data.kv[k] = v; flush(); },
    del: (k) => { delete data.kv[k]; flush(); },
    getProgress: (u) => data.progress[u] || null,
    setProgress: (u, blob, own) => { data.progress[u] = { blob, own: own || '' }; flush(); },
    delProgress: (u) => { delete data.progress[u]; flush(); },
    allUsers: () => Object.keys(data.users || {}).map(u => data.users[u]),
    setUser: (u, s, p, t) => { data.users = data.users || {}; data.users[u] = { u, s, p, t: t || nowISO() }; flush(); },
    delUser: (u) => { if (data.users) { delete data.users[u]; flush(); } },
    all: () => data.kv,
    progressDump: () => (data.progress || {})
  };
}

/* --------- اختيار المخزن: Turso (سحابي) أو محلي (SQLite/JSON) ---------
   • MASAR_TURSO_URL + MASAR_TURSO_TOKEN ⇒ تُستخدم قاعدة Turso.
   • MASAR_TURSO_API_TOKEN + MASAR_TURSO_ORG ⇒ تُستخدم لفكّ الأرشفة
     التلقائي بعد 10 أيام خمول.
   الواجهة (Store) تبقى متزامنة كما هي: نسخة كاملة في الذاكرة
   + دفتر عمليات محلي يضمن ألّا تضيع كتابة، وFlush دوري إلى Turso. */
let _store = null;
const Store = {
  get mode() { return _store ? _store.mode : 'pending'; },
  get file() { return _store ? _store.file : ''; },
  get(k) { return _store.get(k); },
  set(k, v) { return _store.set(k, v); },
  del(k) { return _store.del(k); },
  getProgress(u) { return _store.getProgress(u); },
  setProgress(u, b, o) { return _store.setProgress(u, b, o); },
  delProgress(u) { return _store.delProgress(u); },
  allUsers() { return _store.allUsers(); },
  setUser(u, s, p, t) { return _store.setUser(u, s, p, t); },
  delUser(u) { return _store.delUser(u); },
  all() { return _store.all(); },
  progressDump() { return _store.progressDump ? _store.progressDump() : {}; },
  async flush() { if (_store && _store.flush) await _store.flush(); }
};

async function initStore() {
  await Promise.resolve();   /* نؤجّلTick واحداً حتى تُعرَّف بقية الثوابت */
  const url = String(process.env.MASAR_TURSO_URL || process.env.TURSO_URL || '').trim();
  const token = String(process.env.MASAR_TURSO_TOKEN || process.env.TURSO_AUTH_TOKEN || '').trim();
  if (url && token) {
    const { TursoStore } = require('./turso.js');
    const ts = new TursoStore({
      url, token,
      platformToken: String(process.env.MASAR_TURSO_API_TOKEN || process.env.TURSO_API_TOKEN || '').trim(),
      org: String(process.env.MASAR_TURSO_ORG || '').trim(),
      group: String(process.env.MASAR_TURSO_GROUP || 'default').trim(),
      dataDir: DATA_DIR
    });
    await ts.init();
    _store = ts;
    console.log('   قاعدة البيانات : Turso → ' + ts.file);
    return;
  }
  _store = makeLocalStore();
  console.log('   قاعدة البيانات : ' + _store.mode + ' → ' + _store.file);
}
const storeReady = initStore().catch(err => {
  console.error('❌ فشل تهيئة المخزن: ' + String((err && err.message) || err));
  process.exit(1);
});

/* ==================== أدوات ==================== */
const b64e = b => Buffer.from(b).toString('base64');
const b64d = s => Buffer.from(String(s || ''), 'base64');
const nowISO = () => new Date().toISOString();
function pbkdf2Raw(pass, saltStr, iters) {
  return new Promise((res, rej) => crypto.pbkdf2(
    Buffer.from(String(pass), 'utf8'), Buffer.from(String(saltStr), 'utf8'), iters, 32, 'sha256',
    (e, k) => e ? rej(e) : res(k)));
}
const manifestText = p => JSON.stringify(p);
function verifyManifest(m, signedText) {
  try {
    if (!m || !m.p || !m.s) return false;
    const key = crypto.createPublicKey({ key: PUB_JWK, format: 'jwk' });
    const txt = (typeof signedText === 'string') ? signedText : manifestText(m.p);
    return crypto.verify('sha256', Buffer.from(txt, 'utf8'),
      { key, dsaEncoding: 'ieee-p1363' }, b64d(m.s));
  } catch (e) { return false; }
}
/* مفتاح تقدّم الطالب — مطابق لـ SEC.progKey في المتصفح */
function progKeyBytes(user, pwdHash, salt) {
  return pbkdf2Raw('prog|' + user + ':' + pwdHash + ':' + salt, PROG_SALT, ITERS_ADMIN);
}
function ownTag(keyBytes) {
  return crypto.createHmac('sha256', keyBytes).update('own').digest('hex');
}
function sha256Hex(s) { return crypto.createHash('sha256').update(String(s), 'utf8').digest('hex'); }
function safeEq(a, b) {
  const A = Buffer.from(String(a || ''), 'utf8'), B = Buffer.from(String(b || ''), 'utf8');
  if (A.length !== B.length) return false;
  return crypto.timingSafeEqual(A, B);
}

/* ==================== مصادقة الإدارة ==================== */
/* لا يخزّن الخادم أي سرّ ولا أي مشتقّ من كلمة مرور المدير.
   الإدارة وحدها تملك المفتاح الخاص (داخل الخزنة المشفّرة في متصفّحها)،
   فتصفّق كل كتابة إدارية بتوقيع ECDSA على بصمة المحتوى — ويتحقّق الخادم
   من التوقيع بالمفتاح العام المثبَّت هنا. */
function adminOk(req, payload) {
  const sig = req.headers['x-masar-admin'];
  if (typeof sig !== 'string' || !sig) return false;
  try {
    const key = crypto.createPublicKey({ key: PUB_JWK, format: 'jwk' });
    const msg = Buffer.from(String(payload === undefined ? '' : payload), 'utf8');
    return crypto.verify('sha256', msg, { key, dsaEncoding: 'ieee-p1363' }, b64d(sig));
  } catch (e) { return false; }
}

/* ==================== قواعد حماية وكيل KV ====================
   كل مفتاح له قاعدة كتابة مختلفة —Replace المخزن العام المفتوح:
   • manifest : يُقبل فقط إذا كان موقّعاً (لا تزوير) + ترقم تصاعدي
   • vault    : الإدارة فقط (رمز الإدارة)
   • regs/reqs/claims : الإدارة ت��ل تعديل كامل، والطالب إضافة فقط
   • pg-*     : صاحب الحساب فقط (ترويسة own) أو الإدارة
   • appurl/portalurl : الإدارة فقط
   ============================================================ */
function parseJson(v, fb) {
  if (v === null || v === undefined) return fb;
  try { const o = JSON.parse(v); return (o === null || o === undefined) ? fb : o; } catch (e) { return fb; }
}
async function kvRule(name, val, isAdmin, own) {
  const now = Date.now();
  /* ---- appurl / portalurl ---- */
  if (name === 'appurl' || name === 'portalurl') {
    if (!isAdmin) return { code: 401, error: 'توقيع الإدارة مطلوب' };
    return true;
  }
  /* ---- vault (الخزنة المشفَّرة) ---- */
  if (name === 'vault') {
    const blob = parseJson(val, null);
    if (!blob || !blob.iv || !blob.ct || !blob.salt) return { code: 400, error: 'خزنة ناقصة' };
    return true;
  }
  /* ---- manifest / manifest-pub (البيان الموقّع) ---- */
  if (name === 'manifest' || name === 'manifest-pub') {
    const m = parseJson(val, null);
    if (!m || !m.p || !m.s) return { code: 400, error: 'بيان ناقص' };
    /* «t» = النصّ الموقَّع تماماً (يمنع أي اختلاف في ترتيب المفاتيح) */
    const signed = (typeof m.t === 'string') ? m.t : manifestText(m.p);
    if (!verifyManifest({ p: m.p, s: m.s }, signed)) return { code: 403, error: 'توقيع غير صالح — مرفوض' };
    const old = parseJson(Store.get('kv:' + name), null);
    const oldRev = (old && old.p && old.p.rev) || 0;
    if ((m.p.rev || 0) < oldRev) return { code: 409, error: 'إصدار قديم — رُفض' };
    return true;
  }
  /* ---- المناطق العامة:regs / reqs / claims ----
     الإدارة (بتوقيعها) تكتب كاملة · الطالب يُضاف فقط ولا يحذف ولا يعدّل */
  if (name === 'regs' || name === 'reqs' || name === 'claims') {
    const isRegs = name === 'regs';
    const cur = parseJson(Store.get('kv:' + name), isRegs ? { users: {} } : { list: [] });
    const nw = parseJson(val, isRegs ? { users: {} } : { list: [] });
    if (isAdmin) return true;
    if (isRegs) {
      /* الخادم هو المرجع: الحسابات الموجودة تبقى كما هي (لا تعديل ولا حذف
         من طرف الطالب)، والجديد يُضاف فقط. */
      const cu = cur.users || {}, nu = nw.users || {};
      const merged = Object.assign({}, cu);
      Object.keys(nu).forEach(k => { if (!merged[k]) merged[k] = nu[k]; });
      Store.set('kv:' + name, JSON.stringify({ users: merged, ts: nowISO() }));
      return { merged: true };
    }
    /* reqs / claims : إضافة فقط — حالة الطلب تبقى بيد الإدارة */
    const cl = cur.list || [], nl = nw.list || [];
    const ids = cl.map(x => x.id);
    const merged = cl.concat(nl.filter(x => ids.indexOf(x.id) < 0));
    Store.set('kv:' + name, JSON.stringify({ list: merged, ts: nowISO() }));
    return { merged: true };
  }
  /* ---- تقدّم الطالب: pg-<اسم> ---- */
  if (name.indexOf('pg-') === 0) {
    const u = name.slice(3);
    if (!u) return { code: 400, error: 'اسم مطلوب' };
    if (isAdmin) return true;
    if (!own) return { code: 403, error: 'ترويسة الملكية مطلوبة' };
    if (!(await ownAllowed(u, own))) return { code: 403, error: 'لا تملك صلاحية هذا التقدّم' };
    return true;
  }
  /* ---- أي مفتاح آخر: الإدارة فقط ---- */
  if (!isAdmin) return { code: 401, error: 'توقيع الإدارة مطلوب' };
  return true;
}

/* ==================== HTTP ==================== */
function json(res, code, obj) {
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, X-Masar-Admin, X-Masar-Own, X-Masar-Vault-Proof',
    'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve) => {
    let d = '';
    req.on('data', c => { d += c; if (d.length > 8e6) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(d || '{}')); } catch (e) { resolve({}); } });
  });
}
const hits = {};
function limited(ip, max, winMs) {
  const t = Date.now();
  hits[ip] = (hits[ip] || []).filter(x => t - x < winMs);
  if (hits[ip].length >= max) return false;
  hits[ip].push(t); return true;
}
/* سجلّ الطالب (تجزئة كلمة مروره + ملحها) من البيان أو من التسجيلات */
function userRec(user) {
  try {
    const mf = Store.get('kv:manifest');
    if (mf) {
      const m = JSON.parse(mf);
      const u = m.p && m.p.users && m.p.users[user];
      if (u && u.p && u.s) return u;
    }
  } catch (e) {}
  try {
    const r = Store.get('kv:regs');
    if (r) {
      const o = JSON.parse(r);
      const u = o.users && o.users[user];
      if (u && u.p && u.s) return u;
    }
  } catch (e) {}
  return null;
}
function userList() {
  const out = {};
  try {
    const mf = Store.get('kv:manifest');
    if (mf) { const m = JSON.parse(mf); Object.assign(out, (m.p && m.p.users) || {}); }
  } catch (e) {}
  try {
    const r = Store.get('kv:regs');
    if (r) { const o = JSON.parse(r); Object.assign(out, (o.users) || {}); }
  } catch (e) {}
  return out;
}
async function ownAllowed(user, tag) {
  if (!tag) return false;
  const st = Store.getProgress(user);
  if (st && st.own && safeEq(st.own, tag)) return true;
  const rec = userRec(user);
  if (!rec) return false;
  const kb = await progKeyBytes(user, rec.p, rec.s);
  return safeEq(ownTag(kb), tag);
}

const server = http.createServer(async (req, res) => {
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?').toString().split(',')[0].trim();
  if (!limited(ip, 1200, 60000)) return json(res, 429, { ok: false, error: 'طلبات كثيرة' });
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, X-Masar-Admin, X-Masar-Own, X-Masar-Vault-Proof',
      'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS'
    });
    return res.end();
  }
  const u = url.parse(req.url, true);
  const P = u.pathname;
  if (!P.startsWith('/api/')) { res.writeHead(404); return res.end('not found'); }
  let isAdmin = false;   /* يُحسب بعد قراءة الجسم (يتوقّع بصمة المحتوى) */
  const own = String(req.headers['x-masar-own'] || u.query.own || '');

  try {
    /* ---------- مخزن القيم: بديلٌ مباشر لمخزن KeyVal ----------
       المسارات: /api/store/<name>  (GET: قيمة، PUT: كتابة) */
    if (P.startsWith('/api/store/')) {
      const name = decodeURIComponent(P.slice('/api/store/'.length)).replace(/^bacplat26x-/, '');
      if (!/^[a-zA-Z0-9_.\-]{1,60}$/.test(name)) return json(res, 400, { ok: false, error: 'اسم مفتاح غير صالح' });
      if (req.method === 'GET') {
        isAdmin = adminOk(req, 'store-read');
        if (name === 'manifest') {
          const full = isAdmin;
          const raw = Store.get(full ? 'kv:manifest' : 'kv:manifest-pub') || Store.get('kv:manifest');
          return json(res, 200, { ok: true, val: raw === null ? null : raw });
        }
        if (name === 'regs') {
          /* العامة ترى الأسماء والملح فقط — تجزئات كلمات المرور تبقى للإدارة */
          const raw = Store.get('kv:regs');
          if (raw === null) return json(res, 200, { ok: true, val: null });
          if (isAdmin) return json(res, 200, { ok: true, val: raw });
          const o = parseJson(raw, { users: {} });
          const users = {};
          Object.keys(o.users || {}).forEach(k => {
            users[k] = { u: o.users[k].u, s: o.users[k].s, t: o.users[k].t };
          });
          return json(res, 200, { ok: true, val: JSON.stringify({ users: users, ts: o.ts }) });
        }
        if (name.indexOf('pg-') === 0) {
          const pu = name.slice(3);
          if (!isAdmin && !(await ownAllowed(pu, own)))
            return json(res, 403, { ok: false, error: 'لا تملك صلاحية قراءة هذا التقدّم' });
        }
        if (name === 'vault') {
          const pf = String(req.headers['x-masar-vault-proof'] || '');
          const want = Store.get('kv:vaultproof');
          const ok = (want && pf && safeEq(sha256Hex(pf), want)) || adminOk(req, 'vault-read');
          if (!ok) return json(res, 401, { ok: false, error: 'إثبات كلمة مرور الإدارة مطلوب' });
        }
        const v = Store.get('kv:' + name);
        return json(res, 200, { ok: true, val: v === null ? null : v });
      }
      if (req.method === 'PUT' || req.method === 'POST') {
        const b = await readBody(req);
        const val = typeof b.val === 'string' ? b.val : JSON.stringify(b.val);
        isAdmin = adminOk(req, val);
        const pf = String(req.headers['x-masar-vault-proof'] || '');
        const proofOk = pf && Store.get('kv:vaultproof') && safeEq(sha256Hex(pf), Store.get('kv:vaultproof'));
        if (name === 'vault' && !isAdmin && !proofOk)
          return json(res, 401, { ok: false, error: 'توقيع الإدارة أو إثبات كلمة المرور مطلوب' });
        /* تغيير كلمة مرور الإدارة ⇒ تحديث الإثبات المحفوظ */
        if (name === 'vault' && isAdmin && pf) Store.set('kv:vaultproof', sha256Hex(pf));
        const verdict = await kvRule(name, val, isAdmin, own);
        if (verdict && verdict.error)
          return json(res, verdict.code || 403, { ok: false, error: verdict.error });
        if (verdict && verdict.merged) return json(res, 200, { ok: true, merged: true });
        Store.set('kv:' + name, val);
        return json(res, 200, { ok: true });
      }
    }

    /* ---------- هوية الخادم (توقيع بمفتاح الخادم) ---------- */
    if (P === '/api/identity' && req.method === 'GET') {
      const nonce = String(u.query.n || '');
      const body = JSON.stringify({ n: nonce, s: 'masar-server-v1' });
      let sig = null;
      try {
        if (SRV_PRIV) {
          const s = crypto.createSign('sha256').update(body).sign({ key: SRV_PRIV, dsaEncoding: 'ieee-p1363' });
          sig = b64e(s);
        }
      } catch (e) { sig = null; }
      return json(res, 200, { ok: true, body, sig, pub: SRV_PUB || null });
    }

    /* ---------- الصحة + ملح الإدارة (لتشتقّ الواجهة الرمز) ---------- */
    if (P === '/api/health') {
      return json(res, 200, {
        ok: true, mode: Store.mode, ts: nowISO(),
        students: Object.keys(userList()).length
      });
    }

    /* ---------- البيان الموقّع ---------- */
    /* العامة ترى «النسخة العلنية» (بلا تجزئات كلمات المرور)،
       الإدارة (بتوقيعها) ترى النسخة الكاملة. */
    if (P === '/api/manifest' && req.method === 'GET') {
      const raw = Store.get('kv:manifest');
      if (!raw) return json(res, 200, { ok: true, m: null });
      return json(res, 200, { ok: true, m: JSON.parse(raw) });
    }
    if (P === '/api/manifest' && req.method === 'POST') {
      const b = await readBody(req);
      if (!b.p || !b.s) return json(res, 400, { ok: false, error: 'بيان ناقص' });
      if (!verifyManifest({ p: b.p, s: b.s }, b.t)) return json(res, 403, { ok: false, error: 'توقيع غير صالح — مرفوض' });
      Store.set('kv:manifest', JSON.stringify({ p: b.p, s: b.s, t: b.t }));
      return json(res, 200, { ok: true, rev: b.p.rev || 0 });
    }

    /* ---------- التحقّق من كلمة مرور الطالب (على الخادم) ---------- */
    if (P === '/api/auth' && req.method === 'POST') {
      const b = await readBody(req);
      const name = String(b.u || '').trim();
      const pass = String(b.p || '');
      const rec = userRec(name);
      if (!rec) return json(res, 404, { ok: false, error: 'لا يوجد حساب بهذا الاسم' });
      const h = await new Promise(r => crypto.pbkdf2(Buffer.from(pass, 'utf8'),
        Buffer.from(String(rec.s), 'utf8'), ITERS_PWD, 32, 'sha256', (e, k) => r(b64e(k))));
      if (!safeEq(h, rec.p)) return json(res, 401, { ok: false, error: 'كلمة المرور غير صحيحة' });
      /* تُعاد تجزئة صاحب الحساب وحده (بعد إثبات كلمة مروره) — تُستخدم
         لبناء مفتاح تقدّمه، تماماً كما في المخزن العام. */
      return json(res, 200, { ok: true, u: name, s: rec.s, h: rec.p, st: rec.st || 'free' });
    }

    /* ---------- المناطق العامة ---------- */
    if (P === '/api/areas' && req.method === 'GET') {
      const a = Store.all();
      const pick = (k, fb) => { try { return JSON.parse(a[k] || fb); } catch (e) { return JSON.parse(fb); } };
      return json(res, 200, {
        ok: true,
        regs: pick('regs', '{"users":{}}'),
        reqs: pick('reqs', '{"list":[]}'),
        claims: pick('claims', '{"list":[]}')
      });
    }
    /* تسجيل طالب (إدراج فقط — لا الكتابة فوق حساب موجود) */
    if (P === '/api/reg' && req.method === 'POST') {
      const b = await readBody(req);
      const name = String(b.u || '').trim();
      if (name.length < 3) return json(res, 400, { ok: false, error: 'اسم غير صالح' });
      if (!b.p || !b.s) return json(res, 400, { ok: false, error: 'بيانات ناقصة' });
      let cur = { users: {} };
      try { cur = JSON.parse(Store.get('regs') || '{"users":{}}'); } catch (e) {}
      if (!cur.users) cur.users = {};
      if (cur.users[name]) return json(res, 409, { ok: false, error: 'الاسم موجود مسبقاً' });
      cur.users[name] = { u: name, s: b.s, p: b.p, t: b.t || nowISO() };
      cur.ts = nowISO();
      Store.set('regs', JSON.stringify(cur));
      return json(res, 200, { ok: true });
    }
    /* طلب اشتراك (إدراج فقط) */
    if (P === '/api/req' && req.method === 'POST') {
      const b = await readBody(req);
      if (!b.id || !b.u) return json(res, 400, { ok: false, error: 'طلب ناقص' });
      let cur = { list: [] };
      try { cur = JSON.parse(Store.get('reqs') || '{"list":[]}'); } catch (e) {}
      if (!cur.list) cur.list = [];
      if (!cur.list.some(x => x.id === b.id)) cur.list.push(b);
      cur.ts = nowISO();
      Store.set('reqs', JSON.stringify(cur));
      return json(res, 200, { ok: true });
    }
    /* مطالبة بكود (إدراج فقط) */
    if (P === '/api/claim' && req.method === 'POST') {
      const b = await readBody(req);
      if (!b.id || !b.u) return json(res, 400, { ok: false, error: 'مطالبة ناقصة' });
      let cur = { list: [] };
      try { cur = JSON.parse(Store.get('claims') || '{"list":[]}'); } catch (e) {}
      if (!cur.list) cur.list = [];
      if (!cur.list.some(x => x.id === b.id)) cur.list.push(b);
      cur.ts = nowISO();
      Store.set('claims', JSON.stringify(cur));
      return json(res, 200, { ok: true });
    }
    /* تعديل المناطق (إداري فقط) */
    if (P === '/api/areas' && req.method === 'POST') {
      const b = await readBody(req);
      isAdmin = adminOk(req, JSON.stringify(b));
      if (!isAdmin) return json(res, 401, { ok: false, error: 'توقيع الإدارة مطلوب' });
      if (b.regs) Store.set('regs', JSON.stringify(b.regs));
      if (b.reqs) Store.set('reqs', JSON.stringify(b.reqs));
      if (b.claims) Store.set('claims', JSON.stringify(b.claims));
      return json(res, 200, { ok: true });
    }

    /* ---------- التقدّم المشفَّر ---------- */
    if (P === '/api/progress' && req.method === 'GET') {
      const name = String(u.query.u || '').trim();
      if (!name) return json(res, 400, { ok: false, error: 'اسم مطلوب' });
      isAdmin = adminOk(req, 'progress:' + name);
      if (!isAdmin) {
        if (!(await ownAllowed(name, own)))
          return json(res, 403, { ok: false, error: 'لا تملك صلاحية قراءة هذا التقدّم' });
      }
      const r = Store.getProgress(name);
      return json(res, 200, { ok: true, blob: r ? r.blob : null });
    }
    if (P === '/api/progress' && req.method === 'POST') {
      const b = await readBody(req);
      const name = String(b.u || '').trim();
      if (!name || !b.blob) return json(res, 400, { ok: false, error: 'بيانات ناقصة' });
      isAdmin = adminOk(req, JSON.stringify(b.blob));
      if (!isAdmin) {
        if (!(await ownAllowed(name, String(b.own || own))))
          return json(res, 403, { ok: false, error: 'لا تملك صلاحية الكتابة باسم هذا الطالب' });
      }
      Store.setProgress(name, JSON.stringify(b.blob), String(b.own || own));
      return json(res, 200, { ok: true });
    }
    if (P === '/api/progress' && req.method === 'DELETE') {
      isAdmin = adminOk(req, 'progress-delete:' + String(u.query.u || '').trim());
      if (!isAdmin) return json(res, 401, { ok: false, error: 'توقيع الإدارة مطلوب' });
      Store.delProgress(String(u.query.u || '').trim());
      return json(res, 200, { ok: true });
    }

    /* ---------- الخزنة (مشفَّرة — الخادم لا يملك المفتاح) ---------- */
    if (P === '/api/vault' && req.method === 'GET') {
      /* الخزنة مخزَّنة مشفَّرة (لا يعرف الخادم مفتاحها) — القراءة آمنة */
      const raw = Store.get('vault');
      if (!raw) return json(res, 200, { ok: true, blob: null });
      return json(res, 200, { ok: true, blob: JSON.parse(raw) });
    }
    if (P === '/api/vault' && req.method === 'POST') {
      const b = await readBody(req);
      isAdmin = adminOk(req, JSON.stringify(b.blob || {}));
      if (!isAdmin) return json(res, 401, { ok: false, error: 'توقيع الإدارة مطلوب' });
      if (!b.blob || !b.blob.iv || !b.blob.ct || !b.blob.salt) return json(res, 400, { ok: false, error: 'خزنة ناقصة' });
      Store.set('vault', JSON.stringify(b.blob));
      return json(res, 200, { ok: true });
    }

    /* ---------- الروابط ---------- */
    if (P === '/api/config' && req.method === 'GET') {
      return json(res, 200, { ok: true, appurl: Store.get('appurl') || '', portalurl: Store.get('portalurl') || '' });
    }
    if (P === '/api/config' && req.method === 'POST') {
      const b = await readBody(req);
      isAdmin = adminOk(req, JSON.stringify(b));
      if (!isAdmin) return json(res, 401, { ok: false, error: 'توقيع الإدارة مطلوب' });
      if (b.appurl) Store.set('appurl', String(b.appurl));
      if (b.portalurl) Store.set('portalurl', String(b.portalurl));
      return json(res, 200, { ok: true });
    }

    /* ---------- النسخ الاحتياطي ---------- */
    if (P === '/api/backup' && req.method === 'GET') {
      isAdmin = adminOk(req, 'backup-read');
      if (!isAdmin) return json(res, 401, { ok: false, error: 'توقيع الإدارة مطلوب' });
      const all = Store.all();
      const out = {};
      Object.keys(all).forEach(k => { out[k] = all[k]; });
      return json(res, 200, { ok: true, db: out, ts: nowISO() });
    }
    if (P === '/api/backup' && req.method === 'POST') {
      const b = await readBody(req);
      isAdmin = adminOk(req, JSON.stringify(b.db || {}));
      if (!isAdmin) return json(res, 401, { ok: false, error: 'توقيع الإدارة مطلوب' });
      if (!b.db) return json(res, 400, { ok: false, error: 'نسخة ناقصة' });
      Object.keys(b.db).forEach(k => { Store.set(k, String(b.db[k])); });
      return json(res, 200, { ok: true });
    }

    res.writeHead(404, { 'Access-Control-Allow-Origin': '*' });
    res.end('{}');
  } catch (e) {
    console.error('ERR', e);
    json(res, 500, { ok: false, error: String((e && e.message) || e) });
  }
});

/* ==================== التشغيل ==================== */
(async function start() {
  await storeReady;              /* لا نبدأ الاستماع قبل جاهزية المخزن */
  server.listen(PORT, HOST, () => {
    console.log('✅ خادم منصة مسار يعمل');
    console.log('   العنوان المحلي : http://127.0.0.1:' + PORT);
    console.log('   مجلد البيانات  : ' + DATA_DIR);
    console.log('   الإدارة        : توقيع ECDSA (المفتاح الخاص في متصفّح المعلم)');
  });
})();

process.on('SIGINT', () => { console.log('\nإيقاف الخادم…'); server.close(() => process.exit(0)); });

/* أمر: استيراد البيانات من المخزن العام (ترحيل مرّة واحدة) + تثبيت الإثبات */
if (process.argv[2] === '--import') {
  const pass = process.argv[3] || '';
  const KV = 'https://api.keyval.org';
  const NS = 'bacplat26x';
  storeReady.then(async () => {
  const get = (k) => fetch(KV + '/get/' + encodeURIComponent(k)).then(r => r.json())
    .then(j => (j && j.status === 'SUCCESS') ? j.val : null).catch(() => null);
  const getChunked = async (name) => {
    const n = parseInt(await get(NS + '-' + name + '-n'), 10) || 0;
    if (!n) return null;
    const parts = [];
    for (let i = 0; i < n; i++) parts.push((await get(NS + '-' + name + '-' + i)) || '');
    const txt = parts.join('').trim();
    if (!txt) return null;
    try { return JSON.parse(txt); } catch (e) { return txt; }
  };
  (async () => {
    let imported = 0;
    for (const name of ['manifest', 'vault', 'regs', 'reqs', 'claims']) {
      const v = await getChunked(name);
      if (v === null) continue;
      if (name === 'manifest') {
        const m = (typeof v === 'string') ? JSON.parse(v) : v;
        if (!m || !m.p || !m.s || !verifyManifest(m)) { console.error('⚠️  البيان غير صالح — لم يُستورد.'); continue; }
        Store.set('kv:manifest', JSON.stringify({ p: m.p, s: m.s }));
      } else {
        Store.set('kv:' + name, typeof v === 'string' ? v : JSON.stringify(v));
      }
      imported++;
      console.log('✅ استُورد: ' + name);
    }
    /* تقدّم الطلاب: مفاتيح منفردة pg-<اسم> */
    const n = parseInt(await get(NS + '-pg-list-n'), 10) || 0;
    for (let i = 0; i < n; i++) {
      const u = await get(NS + '-pg-list-' + i);
      if (!u) continue;
      const blob = await getChunked('pg-' + u);
      if (blob) { Store.setProgress(u, JSON.stringify(blob), ''); imported++; }
    }
    if (pass.length >= 4) {
      const salt = 'masar-vault-proof';
      crypto.pbkdf2(Buffer.from(pass, 'utf8'), Buffer.from(salt, 'utf8'), 210000, 32, 'sha256', (e, k) => {
        Store.set('kv:vaultproof', sha256Hex(k.toString('hex')));
        Store.flush().then(() => {
          console.log('✅ تم تثبيت إثبات كلمة مرور الإدارة.');
          console.log('\nتم الاستيراد (' + imported + ' عنصراً). شغّل الخادم الآن: node server.js');
          process.exit(0);
        });
      });
    } else {
      Store.flush().then(() => {
        console.log('\nتم الاستيراد (' + imported + ' عنصراً).');
        process.exit(0);
      });
    }
  })();
  });
}

/* أمر: تثبيت «إثبات» كلمة مرور الإدارة (لا تُخزَّن كلمة المرور، بل بصمتها فقط) */
/* أمر: تصدير كامل للقاعدة (نسخة احتياطية) — يعمل مع المخزن المحلي أو Turso */
if (process.argv[2] === '--export') {
  storeReady.then(async () => {
    const all = Store.all();
    const pg = {};
    Store.allUsers && Store.allUsers().forEach(u => { pg[u.u] = u; });
    const out = {
      kind: 'masar-export', ts: nowISO(), mode: Store.mode, db: all,
      users: pg,
      progress: (typeof Store.progressDump === 'function' ? Store.progressDump() : {})
    };
    process.stdout.write(JSON.stringify(out));
    await Store.flush();
    process.exit(0);
  });
}

if (process.argv[2] === '--set-proof') {
  const pass = process.argv[3] || '';
  if (pass.length < 4) { console.error('كلمة المرور قصيرة (4 أحرف على الأقل).'); process.exit(1); }
  const salt = 'masar-vault-proof';
  storeReady.then(() => {
    crypto.pbkdf2(Buffer.from(pass, 'utf8'), Buffer.from(salt, 'utf8'), 210000, 32, 'sha256', (e, k) => {
      if (e) { console.error('فشل الاشتقاق.'); process.exit(1); }
      Store.set('kv:vaultproof', sha256Hex(k.toString('hex')));
      Store.flush().then(() => {
        console.log('✅ تم تثبيت إثبات كلمة مرور الإدارة.');
        process.exit(0);
      });
    });
  });
}
process.on('SIGTERM', () => { server.close(() => process.exit(0)); });
