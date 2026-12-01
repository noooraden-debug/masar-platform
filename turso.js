/* ============================================================
   تخزين Turso — SQL فوق HTTPS (Hrana over HTTP) بلا أي حزمة npm
   ------------------------------------------------------------
   • يعمل على أي Node 18+ (بلا build ولا WASM) ⇒ مثالي لـ Termux
   • القاعدة تُنشأ من لوحة تحكم Turso في المتصفّح (لا نحتاج الـ CLI:
     ثنائيته مرتبطة بـ glibc ولا تعمل على أندرويد)
   • خطّة المجانية: 100 قاعدة · 5 غيغابايت · 500 مليون قراءة شهرياً
   • ⚠ الخمول 10 أيام ⇒ القاعدة تُؤرشف: لذلك نُبقيها نشطة بنبضة
    _keepalive_ ونُعيد أرشفةها تلقائياً إن حدثت
   ------------------------------------------------------------
   النموذج: الخادم هو الكاتب الوحيد ⇒ نُبقي نسخة كاملة في الذاكرة
   (قراءة فورية كـ SQLite) ونكتب إلى Turso في الخلفية مع «دفتر
   Journa» محلي يضمن ألّا تضيع أي كتابة لو انقطعت الشبكة أو انطفأ
   الهاتف.عند الإقلاع: نحمّل من Turso ثم نعيد تشغيل ما تبقّى في
   الدفتر.
   ============================================================ */
'use strict';

const fs = require('fs');
const path = require('path');

const nowISO = () => new Date().toISOString();

/* فكّ قيمة Turso (نص/عدد/فارغ) */
function decodeVal(v) {
  if (!v || typeof v !== 'object') return null;
  switch (v.type) {
    case 'null': return null;
    case 'integer': return parseInt(v.value, 10);
    case 'float': return parseFloat(v.value);
    case 'blob': return v.value;
    default: return v.value;
  }
}
/* كل بياناتنا نصوص ⇒ نمرّرها كنصّ لتفادي اختلاف تمثيل الأنواع */
function encText(s) {
  return { type: 'text', value: (s === null || s === undefined) ? '' : String(s) };
}

class TursoError extends Error {
  constructor(msg, status) { super(msg); this.status = status || 0; }
}

/* ==================== عميل HTTP ==================== */
class TursoClient {
  constructor(opts) {
    this.url = String(opts.url || '').trim();
    this.token = String(opts.token || '').trim();
    this.platformToken = String(opts.platformToken || '').trim();
    this.org = String(opts.org || '').trim();
    this.group = String(opts.group || 'default').trim();
    this.lastError = null;
    this.unarchiveTries = 0;
  }
  endpoint() {
    let u = this.url.replace(/^libsql:\/\//i, 'https://').replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(u)) throw new TursoError('عنوان Turso غير صالح: ' + this.url);
    return u + '/v2/pipeline';
  }
  host() { return this.endpoint().replace(/\/v2\/pipeline$/, ''); }

  /* دفعة عبارات في اتصال واحد */
  async pipeline(requests) {
    let res;
    try {
      res = await fetch(this.endpoint(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + this.token },
        body: JSON.stringify({ requests })
      });
    } catch (e) {
      throw new TursoError('تعذّر الوصول إلى Turso: ' + (e && e.message ? e.message : e));
    }
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new TursoError('Turso HTTP ' + res.status + ': ' + txt.slice(0, 300), res.status);
    }
    const body = await res.json();
    const results = body.results || [];
    for (const r of results) {
      if (r && r.type === 'error') {
        const m = (r.error && r.error.message) || JSON.stringify(r.error);
        throw new TursoError('Turso: ' + m, 0);
      }
    }
    return results;
  }

  /* تنفيذ عبارة واحدة وإرجاع صفوفها ككائنات */
  async exec(sql, args) {
    const stmt = { sql };
    if (args && args.length) stmt.args = args.map(encText);
    const results = await this.pipeline([{ type: 'execute', stmt }, { type: 'close' }]);
    const r0 = results[0];
    const result = (r0 && r0.response && r0.response.result) || {};
    const cols = (result.cols || []).map(c => c.name);
    const rows = (result.rows || []).map(row => {
      const o = {};
      cols.forEach((c, i) => { o[c] = decodeVal(row[i]); });
      return o;
    });
    return { rows, affected: result.affected_row_count || 0 };
  }

  /* فكّ أرشفة القاعدة (تخطو 10 أيام خمول) ثم إعادة المحاولة */
  async maybeUnarchive(err) {
    if (!err) return false;
    const msg = String(err.message || '').toLowerCase();
    const arch = msg.includes('archiv') || msg.includes('not found') || err.status === 404;
    if (!arch) return false;
    if (!this.platformToken || !this.org) return false;
    if (this.unarchiveTries >= 3) return false;
    this.unarchiveTries++;
    try {
      const r = await fetch('https://api.turso.tech/v1/organizations/' +
        encodeURIComponent(this.org) + '/groups/' + encodeURIComponent(this.group) + '/unarchive', {
        method: 'POST', headers: { 'Authorization': 'Bearer ' + this.platformToken }
      });
      if (r.ok) { this.unarchiveTries = 0; return true; }
    } catch (e) { /* تجاهُل — سيُبلَّغ في السجلّ */ }
    return false;
  }

  /* تنفيذ مع محاولة فكّ الأرشفة عند الحاجة */
  async run(sql, args) {
    try {
      return await this.exec(sql, args);
    } catch (e) {
      this.lastError = e.message;
      if (await this.maybeUnarchive(e)) return await this.exec(sql, args);
      throw e;
    }
  }
}

/* ==================== مخزن Turso (نفس واجهة Store) ==================== */
class TursoStore {
  constructor(opts) {
    this.client = new TursoClient(opts);
    this.mode = 'turso';
    this.file = this.client.host();
    this.dataDir = opts.dataDir;
    this.journalPath = path.join(opts.dataDir, 'turso-journal.log');
    this.kv = new Map();
    this.progress = new Map();
    this.users = new Map();
    this.pending = [];          /* عمليات لم تصل Turso بعد */
    this.flushing = false;
    this.timer = null;
    this.lastError = null;
  }

  /* تهيئة الجداول + تحميل كل البيانات + تشغيل ما تبقّى في الدفتر */
  async init() {
    const c = this.client;
    await c.run('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)');
    await c.run('CREATE TABLE IF NOT EXISTS progress (u TEXT PRIMARY KEY, blob TEXT, own TEXT, t TEXT)');
    await c.run('CREATE TABLE IF NOT EXISTS users (u TEXT PRIMARY KEY, s TEXT, p TEXT, t TEXT)');
    const kv = await c.run('SELECT k,v FROM kv');
    kv.rows.forEach(r => this.kv.set(r.k, r.v));
    const pg = await c.run('SELECT u,blob,own,t FROM progress');
    pg.rows.forEach(r => this.progress.set(r.u, { blob: r.blob, own: r.own || '', t: r.t }));
    const us = await c.run('SELECT u,s,p,t FROM users');
    us.rows.forEach(r => this.users.set(r.u, { u: r.u, s: r.s, p: r.p, t: r.t }));
    this.readJournal();
    await this.flush();
    this.startKeepalive();
    return this;
  }

  /* ---------- دفتر العمليات المعلّقة (Durability) ---------- */
  readJournal() {
    let raw = '';
    try { raw = fs.readFileSync(this.journalPath, 'utf8'); } catch (e) { return; }
    raw.split('\n').forEach(line => {
      if (!line.trim()) return;
      try {
        const op = JSON.parse(line);
        this.applyMem(op);
        this.pending.push(op);
      } catch (e) { /* سطر تالف — نتجاهله */ }
    });
  }
  writeJournal() {
    const tmp = this.journalPath + '.tmp';
    fs.writeFileSync(tmp, this.pending.map(o => JSON.stringify(o)).join('\n') + (this.pending.length ? '\n' : ''));
    fs.renameSync(tmp, this.journalPath);
  }
  applyMem(op) {
    if (op.t === 'kv') this.kv.set(op.k, op.v);
    else if (op.t === 'kvdel') this.kv.delete(op.k);
    else if (op.t === 'pg') this.progress.set(op.u, { blob: op.blob, own: op.own || '', t: op.t });
    else if (op.t === 'pgdel') this.progress.delete(op.u);
    else if (op.t === 'user') this.users.set(op.u, { u: op.u, s: op.s, p: op.p, t: op.tt });
    else if (op.t === 'userdel') this.users.delete(op.u);
  }
  queue(op) {
    this.applyMem(op);
    this.pending.push(op);
    try { this.writeJournal(); } catch (e) { /* الذاكرة تكفي مؤقتاً */ }
    this.scheduleFlush();
  }

  /* إرسال المعلّق إلى Turso (دفعة واحدة) */
  async flush() {
    if (this.flushing) return false;
    if (!this.pending.length) return true;
    this.flushing = true;
    const batch = this.pending.slice();
    const reqs = [];
    for (const op of batch) {
      if (op.t === 'kv')
        reqs.push({ type: 'execute', stmt: { sql: 'INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', args: [encText(op.k), encText(op.v)] } });
      else if (op.t === 'kvdel')
        reqs.push({ type: 'execute', stmt: { sql: 'DELETE FROM kv WHERE k=?', args: [encText(op.k)] } });
      else if (op.t === 'pg')
        reqs.push({ type: 'execute', stmt: { sql: 'INSERT INTO progress(u,blob,own,t) VALUES(?,?,?,?) ON CONFLICT(u) DO UPDATE SET blob=excluded.blob, own=excluded.own, t=excluded.t', args: [encText(op.u), encText(op.blob), encText(op.own || ''), encText(op.tt)] } });
      else if (op.t === 'pgdel')
        reqs.push({ type: 'execute', stmt: { sql: 'DELETE FROM progress WHERE u=?', args: [encText(op.u)] } });
      else if (op.t === 'user')
        reqs.push({ type: 'execute', stmt: { sql: 'INSERT INTO users(u,s,p,t) VALUES(?,?,?,?) ON CONFLICT(u) DO UPDATE SET s=excluded.s, p=excluded.p, t=excluded.t', args: [encText(op.u), encText(op.s), encText(op.p), encText(op.tt)] } });
      else if (op.t === 'userdel')
        reqs.push({ type: 'execute', stmt: { sql: 'DELETE FROM users WHERE u=?', args: [encText(op.u)] } });
    }
    reqs.push({ type: 'close' });
    try {
      await this.client.pipeline(reqs);
      this.pending = this.pending.slice(batch.length);
      try { this.writeJournal(); } catch (e) {}
      this.lastError = null;
      return true;
    } catch (e) {
      this.lastError = String((e && e.message) || e);
      /* نحاول فكّ الأرشفة ثم نعيد المحاولة */
      if (await this.client.maybeUnarchive(e)) {
        try {
          await this.client.pipeline(reqs);
          this.pending = this.pending.slice(batch.length);
          try { this.writeJournal(); } catch (e2) {}
          this.lastError = null;
          return true;
        } catch (e2) { this.lastError = String((e2 && e2.message) || e2); }
      }
      return false;
    } finally {
      this.flushing = false;
    }
  }
  scheduleFlush() {
    if (this.timer) return;
    this.timer = setTimeout(() => { this.timer = null; this.flush().catch(() => {}); }, 400);
    if (this.timer.unref) this.timer.unref();
  }

  /* نبضة التطهير: تمنع أرشفة القاعدة بعد 10 أيام خمول */
  startKeepalive() {
    const beat = async () => {
      const ok = await this.client.run(
        'INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v',
        ['__keepalive', nowISO()]).then(() => true).catch((e) => { this.lastError = String((e && e.message) || e); return false; });
      if (ok) this.kv.set('__keepalive', nowISO());
    };
    beat();
    const iv = setInterval(beat, 6 * 60 * 60 * 1000);   /* كل 6 ساعات */
    if (iv.unref) iv.unref();
    this.keepTimer = iv;
  }

  /* ---------- واجهة التخزين (نفس شكل Store المحلي) ---------- */
  get(k) { const v = this.kv.get(k); return v === undefined ? null : v; }
  set(k, v) { this.queue({ t: 'kv', k, v }); }
  del(k) { this.queue({ t: 'kvdel', k }); }
  getProgress(u) { return this.progress.get(u) || null; }
  setProgress(u, blob, own) { this.queue({ t: 'pg', u, blob, own: own || '', tt: nowISO() }); }
  delProgress(u) { this.queue({ t: 'pgdel', u }); }
  allUsers() { return Array.from(this.users.values()); }
  setUser(u, s, p, t) { this.queue({ t: 'user', u, s, p, tt: t || nowISO() }); }
  delUser(u) { this.queue({ t: 'userdel', u }); }
  all() { const o = {}; this.kv.forEach((v, k) => { o[k] = v; }); return o; }
  progressDump() { const o = {}; this.progress.forEach((v, k) => { o[k] = { blob: v.blob, own: v.own }; }); return o; }
}

module.exports = { TursoClient, TursoStore, TursoError };
