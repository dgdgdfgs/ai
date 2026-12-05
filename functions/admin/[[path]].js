const PBKDF2_ITER = 10000;
const TZ_OFFSET_MS = 8 * 3600 * 1000;

const DEFAULT_CONFIG = { favicon: '', githubAuth: true, features: { agent: true, device: true } };
const DEFAULT_SETTINGS = { siteName: 'AI 控制台', footer: '', sessionHours: 12, monitorInterval: 60 };

function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}
const now = () => Date.now();
const uid = () => crypto.randomUUID().replace(/-/g, '');
const hasDB = (env) => !!(env && env.DB && typeof env.DB.prepare === 'function');

const toHex = (buf) => Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');

async function hashPass(pass, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: new TextEncoder().encode(salt), iterations: PBKDF2_ITER, hash: 'SHA-256' }, key, 256);
  return toHex(bits);
}
async function hashNew(pass) {
  const salt = uid();
  return { salt, hash: await hashPass(pass, salt) };
}
function safeEqual(a, b) {
  a = String(a); b = String(b);
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

let secretCache = null;
async function getSecret(env) {
  if (env.ADMIN_SECRET) return String(env.ADMIN_SECRET);
  if (secretCache) return secretCache;
  let row = await env.DB.prepare('SELECT v FROM config WHERE k=?').bind('secret').first();
  if (!row) {
    const s = toHex(crypto.getRandomValues(new Uint8Array(32)));
    await env.DB.prepare('INSERT OR IGNORE INTO config (k,v) VALUES (?,?)').bind('secret', s).run();
    row = await env.DB.prepare('SELECT v FROM config WHERE k=?').bind('secret').first();
  }
  secretCache = row.v;
  return secretCache;
}
async function hmacSign(env, payload) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(await getSecret(env)),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload)));
}
async function makeToken(env, admin, hours) {
  const exp = now() + hours * 3600 * 1000;
  const payload = exp + '.' + admin.id;
  return payload + '.' + (await hmacSign(env, payload));
}
async function verifyToken(env, token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;
    const exp = Number(parts[0]);
    if (!exp || now() > exp) return null;
    if (!safeEqual(await hmacSign(env, parts[0] + '.' + parts[1]), parts[2])) return null;
    return { exp, id: parts[1] };
  } catch (e) { return null; }
}
const getBearer = (req) => (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
const clientIp = (req) => (req.headers.get('CF-Connecting-IP') || req.headers.get('X-Forwarded-For') || '').split(',')[0].trim();

const INIT_SQL = [
  'CREATE TABLE IF NOT EXISTS admins (id TEXT PRIMARY KEY, username TEXT UNIQUE, salt TEXT, pass_hash TEXT, role TEXT, disabled INTEGER DEFAULT 0, created_at INTEGER)',
  'CREATE TABLE IF NOT EXISTS attempts (id TEXT PRIMARY KEY, username TEXT, ok INTEGER, ip TEXT, created_at INTEGER)',
  'CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, admin TEXT, action TEXT, detail TEXT, created_at INTEGER)',
  'CREATE TABLE IF NOT EXISTS config (k TEXT PRIMARY KEY, v TEXT)',
  'CREATE TABLE IF NOT EXISTS nodes (id TEXT PRIMARY KEY, name TEXT, host TEXT, type TEXT, status TEXT, remark TEXT, last_seen INTEGER, created_at INTEGER)',
  'CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, level TEXT, title TEXT, content TEXT, status TEXT, created_at INTEGER)',
  'CREATE INDEX IF NOT EXISTS idx_attempts_time ON attempts (created_at)',
  'CREATE INDEX IF NOT EXISTS idx_audit_time ON audit (created_at)',
  'CREATE TABLE IF NOT EXISTS login_logs (id TEXT PRIMARY KEY, kind TEXT, method TEXT, account TEXT, phone TEXT, ok INTEGER, reason TEXT, ip TEXT, ua TEXT, created_at INTEGER)',
  'CREATE INDEX IF NOT EXISTS idx_login_logs_time ON login_logs (created_at)'
];
let dbReady = false;
async function initDB(env) {
  if (dbReady) return;
  await env.DB.batch(INIT_SQL.map((s) => env.DB.prepare(s)));
  dbReady = true;
}

async function updateRow(env, table, id, fields) {
  const keys = Object.keys(fields);
  if (!keys.length) return;
  const sql = 'UPDATE ' + table + ' SET ' + keys.map((k) => k + '=?').join(',') + ' WHERE id=?';
  await env.DB.prepare(sql).bind(...keys.map((k) => fields[k]), id).run();
}
const findAdmin = (env, u) => env.DB.prepare('SELECT * FROM admins WHERE username=?').bind(u).first();
const getAdminById = (env, id) => env.DB.prepare('SELECT * FROM admins WHERE id=?').bind(id).first();
async function writeLoginLog(env, rec) {
  await env.DB.prepare('INSERT INTO login_logs (id,kind,method,account,phone,ok,reason,ip,ua,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
    .bind(uid(), rec.kind, rec.method, rec.account || '', rec.phone || '', rec.ok ? 1 : 0,
      String(rec.reason || '').slice(0, 200), rec.ip || '', String(rec.ua || '').slice(0, 200), now()).run();
}
async function audit(env, admin, action, detail) {
  await env.DB.prepare('INSERT INTO audit (id,admin,action,detail,created_at) VALUES (?,?,?,?,?)')
    .bind(uid(), admin, action, String(detail || '').slice(0, 500), now()).run();
}
async function readKV(env, key, defaults) {
  const row = await env.DB.prepare('SELECT v FROM config WHERE k=?').bind(key).first();
  if (row) { try { return JSON.parse(row.v); } catch (e) {} }
  return null;
}
async function writeKV(env, key, obj) {
  await env.DB.prepare('INSERT INTO config (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v')
    .bind(key, JSON.stringify(obj)).run();
}
async function readConfig(env) {
  const o = (await readKV(env, 'site')) || {};
  return {
    favicon: typeof o.favicon === 'string' ? o.favicon : '',
    githubAuth: o.githubAuth === undefined ? DEFAULT_CONFIG.githubAuth : !!o.githubAuth,
    features: Object.assign({}, DEFAULT_CONFIG.features, o.features || {})
  };
}
async function readSettings(env) {
  return Object.assign({}, DEFAULT_SETTINGS, (await readKV(env, 'system')) || {});
}

async function computeMetrics(env) {
  const one = async (sql, ...b) => (await env.DB.prepare(sql).bind(...b).first()) || {};
  const dayExpr = "date((created_at+" + TZ_OFFSET_MS + ")/1000,'unixepoch')";
  const dayKey = (ms) => new Date(ms + TZ_OFFSET_MS).toISOString().slice(0, 10);
  const today = dayKey(now());
  const trendMap = {};
  for (let i = 6; i >= 0; i--) trendMap[dayKey(now() - i * 86400000)] = 0;
  const since = now() - 8 * 86400000;

  const [total, success, todayRow, audits, nodes, online, active, trendRows] = await Promise.all([
    one('SELECT COUNT(*) c FROM attempts'),
    one('SELECT COUNT(*) c FROM attempts WHERE ok=1'),
    one('SELECT COUNT(*) c FROM attempts WHERE ' + dayExpr + '=?', today),
    one('SELECT COUNT(*) c FROM audit'),
    one('SELECT COUNT(*) c FROM nodes'),
    one("SELECT COUNT(*) c FROM nodes WHERE status='online'"),
    one("SELECT COUNT(*) c FROM alerts WHERE status='active'"),
    env.DB.prepare('SELECT ' + dayExpr + ' d, COUNT(*) c FROM attempts WHERE created_at>=? GROUP BY d').bind(since).all()
  ]);
  (trendRows.results || []).forEach((r) => { if (r.d in trendMap) trendMap[r.d] = r.c; });
  return {
    totalLogins: total.c || 0,
    todayLogins: todayRow.c || 0,
    successLogins: success.c || 0,
    failLogins: (total.c || 0) - (success.c || 0),
    totalAudit: audits.c || 0,
    nodeCount: nodes.c || 0,
    onlineNodes: online.c || 0,
    activeAlerts: active.c || 0,
    trend: Object.keys(trendMap).map((k) => ({ date: k, count: trendMap[k] }))
  };
}

const canManage = (me) => me.role === 'owner';
const LEVELS = ['info', 'warning', 'critical'];
const USER_RE = /^[\w.\-@\u4e00-\u9fa5]{2,32}$/;

async function readBody(request) { try { return (await request.json()) || {}; } catch (e) { return {}; } }

async function handle(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  let p = url.pathname.replace(/^\/admin\/?/, '').replace(/\/$/, '');
  if (!p) p = 'index';
  const method = request.method;

  if (!hasDB(env)) {
    return json({ success: false, message: '未绑定 D1 数据库:请到 Pages 项目 → 设置 → 绑定 → 添加「D1 数据库」,变量名填 DB,然后重新部署', db: 'none' }, 503);
  }
  await initDB(env);

  if (p === 'status' && method === 'GET') {
    const r = await env.DB.prepare('SELECT id FROM admins LIMIT 1').first();
    return json({ success: true, initialized: !!r, db: 'd1', needSetupToken: !!env.SETUP_TOKEN });
  }
  if (p === 'config' && method === 'GET') return json({ success: true, config: await readConfig(env), persisted: true });
  if (p === 'settings' && method === 'GET') return json({ success: true, settings: await readSettings(env), persisted: true });

  if (p === 'setup' && method === 'POST') {
    const exist = await env.DB.prepare('SELECT id FROM admins LIMIT 1').first();
    if (exist) return json({ success: false, message: '管理员已初始化,不能重复设置' }, 403);
    const body = await readBody(request);
    if (env.SETUP_TOKEN && !safeEqual(body.setupToken || '', env.SETUP_TOKEN)) return json({ success: false, message: '初始化口令错误' }, 403);
    const username = String(body.username || body.user || '').trim();
    const pass = String(body.password || '');
    if (!USER_RE.test(username)) return json({ success: false, message: '账号 2-32 位,可用字母数字中文 _ . - @' }, 400);
    if (pass.length < 8) return json({ success: false, message: '密码至少 8 位' }, 400);
    const h = await hashNew(pass);
    const admin = { id: uid(), username, role: 'owner' };
    await env.DB.prepare('INSERT INTO admins (id,username,salt,pass_hash,role,disabled,created_at) VALUES (?,?,?,?,?,0,?)')
      .bind(admin.id, username, h.salt, h.hash, 'owner', now()).run();
    await audit(env, username, 'setup', '初始化所有者账号');
    const st = await readSettings(env);
    return json({ success: true, token: await makeToken(env, admin, st.sessionHours), user: admin });
  }

  if (p === 'login' && method === 'POST') {
    const body = await readBody(request);
    const username = String(body.username || body.user || '').trim().slice(0, 64);
    const pass = String(body.password || '');
    const ip = clientIp(request);
    const since = now() - 600000;
    const byUser = await env.DB.prepare('SELECT COUNT(*) c FROM attempts WHERE ok=0 AND username=? AND created_at>?').bind(username, since).first();
    const byIp = ip ? await env.DB.prepare('SELECT COUNT(*) c FROM attempts WHERE ok=0 AND ip=? AND created_at>?').bind(ip, since).first() : { c: 0 };
    if ((byUser && byUser.c >= 5) || (byIp && byIp.c >= 10)) return json({ success: false, message: '尝试次数过多,请 10 分钟后再试' }, 429);

    let okUser = null;
    const a = await findAdmin(env, username);
    if (a && !a.disabled && a.pass_hash && (await hashPass(pass, a.salt || '')) === a.pass_hash) okUser = a;
    await env.DB.prepare('INSERT INTO attempts (id,username,ok,ip,created_at) VALUES (?,?,?,?,?)')
      .bind(uid(), username, okUser ? 1 : 0, ip, now()).run();
    try {
      await writeLoginLog(env, { kind: 'admin', method: 'password', account: username, phone: '', ok: !!okUser,
        reason: okUser ? '登录成功' : '账号或密码错误', ip: ip, ua: request.headers.get('User-Agent') || '' });
    } catch (e) {}
    if (!okUser) return json({ success: false, message: '账号或密码错误' }, 401);
    await audit(env, okUser.username, 'login', '登录成功');
    const st = await readSettings(env);
    return json({ success: true, token: await makeToken(env, okUser, st.sessionHours), user: { id: okUser.id, username: okUser.username, role: okUser.role } });
  }

  const sess = await verifyToken(env, getBearer(request));
  if (!sess) return json({ success: false, message: '登录已过期,请重新登录' }, 401);
  const me = await getAdminById(env, sess.id);
  if (!me) return json({ success: false, message: '登录已过期,请重新登录' }, 401);
  if (me.disabled) return json({ success: false, message: '账号已被禁用' }, 403);
  const deny = () => json({ success: false, message: '无权限(仅所有者可操作)' }, 403);

  if (p === 'me' && method === 'GET') return json({ success: true, user: { id: me.id, username: me.username, role: me.role } });
  if (p === 'check' && method === 'GET') return json({ success: true, valid: true, role: me.role });
  if (p === 'index') return json({ success: true, name: 'admin api', db: 'd1' });

  if (p === 'password' && method === 'POST') {
    const body = await readBody(request);
    const pass = String(body.password || '');
    if (pass.length < 6) return json({ success: false, message: '密码至少 6 位' }, 400);
    const h = await hashNew(pass);
    await updateRow(env, 'admins', me.id, { salt: h.salt, pass_hash: h.hash });
    await audit(env, me.username, 'password_change', '修改自己的密码');
    return json({ success: true });
  }

  if (p === 'attempts' && method === 'GET') {
    const r = await env.DB.prepare('SELECT * FROM attempts ORDER BY created_at DESC LIMIT 500').all();
    return json({ success: true, list: r.results || [] });
  }
  if (p === 'login-logs' && method === 'GET') {
    const r = await env.DB.prepare('SELECT * FROM login_logs ORDER BY created_at DESC LIMIT 500').all();
    return json({ success: true, list: r.results || [] });
  }
  if (p === 'audit' && method === 'GET') {
    const r = await env.DB.prepare('SELECT * FROM audit ORDER BY created_at DESC LIMIT 500').all();
    return json({ success: true, list: r.results || [] });
  }
  if (p === 'metrics' && method === 'GET') return json({ success: true, metrics: await computeMetrics(env) });

  if (p === 'config' && method === 'POST') {
    if (!canManage(me)) return deny();
    const body = await readBody(request);
    const c = body.config || body;
    if (typeof c.favicon === 'string' && c.favicon.length > 1500000) return json({ success: false, message: '图标过大,请使用 1MB 以内的图片' }, 400);
    const clean = {
      favicon: typeof c.favicon === 'string' ? c.favicon : '',
      githubAuth: !!c.githubAuth,
      features: { agent: !(c.features && c.features.agent === false), device: !(c.features && c.features.device === false) }
    };
    await writeKV(env, 'site', clean);
    await audit(env, me.username, 'config_update', '修改站点配置');
    return json({ success: true, config: clean, persisted: true });
  }
  if (p === 'settings' && method === 'POST') {
    if (!canManage(me)) return deny();
    const body = await readBody(request);
    const s = body.settings || body;
    const clean = {
      siteName: (typeof s.siteName === 'string' && s.siteName.trim()) ? s.siteName.trim().slice(0, 80) : DEFAULT_SETTINGS.siteName,
      footer: typeof s.footer === 'string' ? s.footer.slice(0, 200) : '',
      sessionHours: Math.min(720, Math.max(1, Number(s.sessionHours) || 12)),
      monitorInterval: Math.min(3600, Math.max(10, Number(s.monitorInterval) || 60))
    };
    await writeKV(env, 'system', clean);
    await audit(env, me.username, 'settings_update', '修改系统设置');
    return json({ success: true, settings: clean, persisted: true });
  }

  if (p === 'admins' && method === 'GET') {
    if (!canManage(me)) return deny();
    const r = await env.DB.prepare('SELECT id,username,role,disabled,created_at FROM admins ORDER BY created_at').all();
    return json({ success: true, list: r.results || [] });
  }
  if (p === 'admins' && method === 'POST') {
    if (!canManage(me)) return deny();
    const body = await readBody(request);
    const username = String(body.username || '').trim();
    if (!USER_RE.test(username)) return json({ success: false, message: '账号 2-32 位,可用字母数字中文 _ . - @' }, 400);
    if (await findAdmin(env, username)) return json({ success: false, message: '账号已存在' }, 400);
    const pass = String(body.password || '');
    if (pass.length < 6) return json({ success: false, message: '密码至少 6 位' }, 400);
    const role = body.role === 'admin' ? 'admin' : 'viewer';
    const h = await hashNew(pass);
    const id = uid();
    await env.DB.prepare('INSERT INTO admins (id,username,salt,pass_hash,role,disabled,created_at) VALUES (?,?,?,?,?,0,?)')
      .bind(id, username, h.salt, h.hash, role, now()).run();
    await audit(env, me.username, 'admin_create', '创建子账号 ' + username + '(' + role + ')');
    return json({ success: true, id });
  }

  let m;
  if ((m = p.match(/^admins\/([\w-]+)$/)) && (method === 'POST' || method === 'DELETE')) {
    if (!canManage(me)) return deny();
    const target = await getAdminById(env, m[1]);
    if (!target) return json({ success: false, message: '账号不存在' }, 404);
    if (target.role === 'owner') return json({ success: false, message: '不能修改或删除所有者账号' }, 400);
    if (method === 'DELETE') {
      await env.DB.prepare('DELETE FROM admins WHERE id=?').bind(target.id).run();
      await audit(env, me.username, 'admin_delete', '删除子账号 ' + target.username);
      return json({ success: true });
    }
    const body = await readBody(request);
    const fields = {};
    if (body.role === 'admin' || body.role === 'viewer') fields.role = body.role;
    if (typeof body.disabled === 'boolean') fields.disabled = body.disabled ? 1 : 0;
    if (body.password) {
      if (String(body.password).length < 6) return json({ success: false, message: '密码至少 6 位' }, 400);
      const h = await hashNew(String(body.password));
      fields.salt = h.salt; fields.pass_hash = h.hash;
    }
    await updateRow(env, 'admins', target.id, fields);
    await audit(env, me.username, 'admin_update', '修改子账号 ' + target.username + (body.password ? '(含重置密码)' : ''));
    return json({ success: true });
  }

  if (p === 'nodes' && method === 'GET') {
    const r = await env.DB.prepare('SELECT * FROM nodes ORDER BY created_at DESC').all();
    return json({ success: true, list: r.results || [] });
  }
  if (p === 'nodes' && method === 'POST') {
    if (!canManage(me)) return deny();
    const body = await readBody(request);
    const name = String(body.name || '').trim().slice(0, 80);
    if (!name) return json({ success: false, message: '请输入节点名称' }, 400);
    const online = body.status === 'online';
    const rec = { id: uid(), name, host: String(body.host || '').trim().slice(0, 200), type: String(body.type || 'edge').trim().slice(0, 40) || 'edge',
      status: online ? 'online' : 'offline', remark: String(body.remark || '').slice(0, 300), last_seen: online ? now() : 0, created_at: now() };
    await env.DB.prepare('INSERT INTO nodes (id,name,host,type,status,remark,last_seen,created_at) VALUES (?,?,?,?,?,?,?,?)')
      .bind(rec.id, rec.name, rec.host, rec.type, rec.status, rec.remark, rec.last_seen, rec.created_at).run();
    await audit(env, me.username, 'node_create', '新增节点 ' + name);
    return json({ success: true, node: rec });
  }
  if ((m = p.match(/^nodes\/([\w-]+)$/)) && (method === 'POST' || method === 'DELETE')) {
    if (!canManage(me)) return deny();
    const node = await env.DB.prepare('SELECT * FROM nodes WHERE id=?').bind(m[1]).first();
    if (!node) return json({ success: false, message: '节点不存在' }, 404);
    if (method === 'DELETE') {
      await env.DB.prepare('DELETE FROM nodes WHERE id=?').bind(node.id).run();
      await audit(env, me.username, 'node_delete', '删除节点 ' + node.name);
      return json({ success: true });
    }
    const body = await readBody(request);
    const f = {};
    if (body.name !== undefined) { f.name = String(body.name).trim().slice(0, 80); if (!f.name) return json({ success: false, message: '节点名称不能为空' }, 400); }
    if (body.host !== undefined) f.host = String(body.host).trim().slice(0, 200);
    if (body.type !== undefined) f.type = String(body.type).trim().slice(0, 40);
    if (body.status !== undefined) { f.status = body.status === 'online' ? 'online' : 'offline'; if (f.status === 'online') f.last_seen = now(); }
    if (body.remark !== undefined) f.remark = String(body.remark).slice(0, 300);
    await updateRow(env, 'nodes', node.id, f);
    await audit(env, me.username, 'node_update', '修改节点 ' + node.name);
    return json({ success: true });
  }

  if (p === 'alerts' && method === 'GET') {
    const r = await env.DB.prepare('SELECT * FROM alerts ORDER BY created_at DESC').all();
    return json({ success: true, list: r.results || [] });
  }
  if (p === 'alerts' && method === 'POST') {
    if (!canManage(me)) return deny();
    const body = await readBody(request);
    const title = String(body.title || '').trim().slice(0, 120);
    if (!title) return json({ success: false, message: '请输入告警标题' }, 400);
    const rec = { id: uid(), level: LEVELS.indexOf(body.level) >= 0 ? body.level : 'info', title, content: String(body.content || '').slice(0, 1000), status: 'active', created_at: now() };
    await env.DB.prepare('INSERT INTO alerts (id,level,title,content,status,created_at) VALUES (?,?,?,?,?,?)')
      .bind(rec.id, rec.level, rec.title, rec.content, rec.status, rec.created_at).run();
    await audit(env, me.username, 'alert_create', '新增告警 ' + title);
    return json({ success: true, alert: rec });
  }
  if ((m = p.match(/^alerts\/([\w-]+)$/)) && (method === 'POST' || method === 'DELETE')) {
    if (!canManage(me)) return deny();
    const al = await env.DB.prepare('SELECT * FROM alerts WHERE id=?').bind(m[1]).first();
    if (!al) return json({ success: false, message: '告警不存在' }, 404);
    if (method === 'DELETE') {
      await env.DB.prepare('DELETE FROM alerts WHERE id=?').bind(al.id).run();
      await audit(env, me.username, 'alert_delete', '删除告警 ' + al.title);
      return json({ success: true });
    }
    const body = await readBody(request);
    const f = {};
    if (body.status === 'active' || body.status === 'resolved') f.status = body.status;
    if (LEVELS.indexOf(body.level) >= 0) f.level = body.level;
    if (body.title !== undefined) f.title = String(body.title).trim().slice(0, 120);
    if (body.content !== undefined) f.content = String(body.content).slice(0, 1000);
    await updateRow(env, 'alerts', al.id, f);
    await audit(env, me.username, 'alert_update', (f.status === 'resolved' ? '解决告警 ' : '修改告警 ') + al.title);
    return json({ success: true });
  }

  return json({ success: false, message: 'not found' }, 404);
}

export async function onRequest(context) {
  try {
    return await handle(context);
  } catch (e) {
    return json({ success: false, message: '服务端错误: ' + String((e && e.message) || e) }, 500);
  }
}