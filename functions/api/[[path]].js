const TOKEN_SECRET = 'xz-admin-secret-2026';
const DEFAULT_USER = 'Admin';
const DEFAULT_PASS = 'Aa125815';
const SESSION_MS = 12 * 3600 * 1000;

const DEFAULT_CONFIG = { favicon: '', githubAuth: true, features: { agent: true, device: true } };

let mem = { admins: null, attempts: [], audit: [], config: null, initialized: false };

function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}
function hasDB(env) { return !!(env && env.DB); }
function now() { return Date.now(); }
function uid() { return Math.random().toString(36).slice(2) + Date.now().toString(36); }

async function hashPass(pass, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: new TextEncoder().encode(salt), iterations: 100000, hash: 'SHA-256' }, key, 256);
  return Array.from(new Uint8Array(bits)).map(function(b){ return b.toString(16).padStart(2, '0'); }).join('');
}
async function hashRandom(pass) {
  const salt = uid();
  return { salt: salt, hash: await hashPass(pass, salt) };
}
async function verifyPass(pass, salt, hash) {
  return (await hashPass(pass, salt)) === hash;
}

async function hmacSign(payload) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(TOKEN_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return btoa(String.fromCharCode.apply(null, new Uint8Array(sig)));
}
async function makeToken(admin) {
  const exp = now() + SESSION_MS;
  const payload = exp + '.' + admin.id + '.' + admin.role;
  return payload + '.' + await hmacSign(payload);
}
async function verifyToken(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 4) return null;
    const payload = parts[0] + '.' + parts[1] + '.' + parts[2];
    if (!parts[0] || now() > Number(parts[0])) return null;
    if (await hmacSign(payload) !== parts[3]) return null;
    return { exp: Number(parts[0]), id: parts[1], role: parts[2] };
  } catch (e) { return null; }
}
function getBearer(request) { return (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, ''); }
function clientIp(request) { return request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || ''; }

async function initDB(env) {
  if (!hasDB(env)) return;
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS admins (id TEXT PRIMARY KEY, username TEXT UNIQUE, salt TEXT, pass_hash TEXT, role TEXT, disabled INTEGER DEFAULT 0, created_at INTEGER)').run();
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS attempts (id TEXT PRIMARY KEY, username TEXT, ok INTEGER, ip TEXT, created_at INTEGER)').run();
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, admin TEXT, action TEXT, detail TEXT, created_at INTEGER)').run();
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS config (k TEXT PRIMARY KEY, v TEXT)').run();
  const row = await env.DB.prepare('SELECT id FROM admins WHERE username=?').bind(DEFAULT_USER).first();
  if (!row) {
    const h = await hashRandom(DEFAULT_PASS);
    await env.DB.prepare('INSERT INTO admins (id,username,salt,pass_hash,role,disabled,created_at) VALUES (?,?,?,?,?,?,?)')
      .bind(uid(), DEFAULT_USER, h.salt, h.hash, 'owner', 0, now()).run();
  }
}
function initMem() {
  if (mem.initialized) return;
  mem.initialized = true;
  mem.admins = [{ id: uid(), username: DEFAULT_USER, salt: '', pass_hash: '', role: 'owner', disabled: 0, created_at: now() }];
  // 延迟计算 hash：首次用到时补
  mem.admins[0]._pass = DEFAULT_PASS;
}

async function findAdmin(env, username) {
  if (hasDB(env)) return await env.DB.prepare('SELECT * FROM admins WHERE username=?').bind(username).first();
  initMem();
  return mem.admins.find(function(a){ return a.username === username; }) || null;
}
async function getAdminById(env, id) {
  if (hasDB(env)) return await env.DB.prepare('SELECT * FROM admins WHERE id=?').bind(id).first();
  initMem();
  return mem.admins.find(function(a){ return a.id === id; }) || null;
}
async function listAdmins(env) {
  if (hasDB(env)) { const r = await env.DB.prepare('SELECT id,username,role,disabled,created_at FROM admins ORDER BY created_at').all(); return r.results || []; }
  initMem();
  return mem.admins.map(function(a){ return { id:a.id, username:a.username, role:a.role, disabled:a.disabled, created_at:a.created_at }; });
}
async function addAdmin(env, data) {
  if (hasDB(env)) { await env.DB.prepare('INSERT INTO admins (id,username,salt,pass_hash,role,disabled,created_at) VALUES (?,?,?,?,?,?,?)').bind(data.id, data.username, data.salt, data.pass_hash, data.role, 0, now()).run(); return; }
  initMem(); mem.admins.push({ id:data.id, username:data.username, salt:data.salt, pass_hash:data.pass_hash, role:data.role, disabled:0, created_at:now() });
}
async function updateAdmin(env, id, fields) {
  if (hasDB(env)) {
    const sets = [], vals = [];
    Object.keys(fields).forEach(function(k){ sets.push(k + '=?'); vals.push(fields[k]); });
    vals.push(id);
    await env.DB.prepare('UPDATE admins SET ' + sets.join(',') + ' WHERE id=?').bind.apply(null, vals).run();
    return;
  }
  initMem(); const a = mem.admins.find(function(x){ return x.id === id; }); if (a) Object.assign(a, fields);
}
async function deleteAdmin(env, id) {
  if (hasDB(env)) { await env.DB.prepare('DELETE FROM admins WHERE id=?').bind(id).run(); return; }
  initMem(); mem.admins = mem.admins.filter(function(a){ return a.id !== id; });
}
async function addAttempt(env, rec) {
  if (hasDB(env)) { await env.DB.prepare('INSERT INTO attempts (id,username,ok,ip,created_at) VALUES (?,?,?,?,?)').bind(rec.id, rec.username, rec.ok?1:0, rec.ip, rec.created_at).run(); return; }
  mem.attempts.push(rec);
}
async function listAttempts(env) {
  if (hasDB(env)) { const r = await env.DB.prepare('SELECT * FROM attempts ORDER BY created_at DESC LIMIT 200').all(); return r.results || []; }
  return mem.attempts.slice().reverse().slice(0, 200);
}
async function addAudit(env, rec) {
  if (hasDB(env)) { await env.DB.prepare('INSERT INTO audit (id,admin,action,detail,created_at) VALUES (?,?,?,?,?)').bind(rec.id, rec.admin, rec.action, rec.detail, rec.created_at).run(); return; }
  mem.audit.push(rec);
}
async function listAudit(env) {
  if (hasDB(env)) { const r = await env.DB.prepare('SELECT * FROM audit ORDER BY created_at DESC LIMIT 300').all(); return r.results || []; }
  return mem.audit.slice().reverse().slice(0, 300);
}
async function readConfig(env) {
  if (hasDB(env)) {
    const row = await env.DB.prepare('SELECT v FROM config WHERE k=?').bind('site').first();
    if (row) { try { return Object.assign({}, DEFAULT_CONFIG, JSON.parse(row.v), { features: Object.assign({}, DEFAULT_CONFIG.features, (JSON.parse(row.v).features||{})) }); } catch(e){} }
    return Object.assign({}, DEFAULT_CONFIG, { features: Object.assign({}, DEFAULT_CONFIG.features) });
  }
  if (mem.config) return mem.config;
  return Object.assign({}, DEFAULT_CONFIG, { features: Object.assign({}, DEFAULT_CONFIG.features) });
}
async function writeConfig(env, cfg) {
  const clean = {
    favicon: typeof cfg.favicon === 'string' ? cfg.favicon.slice(0, 200000) : '',
    githubAuth: !!cfg.githubAuth,
    features: { agent: cfg.features && cfg.features.agent !== false, device: cfg.features && cfg.features.device !== false }
  };
  if (hasDB(env)) await env.DB.prepare('INSERT INTO config (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind('site', JSON.stringify(clean)).run();
  mem.config = clean;
  return clean;
}

function roleCan(role, need) {
  if (role === 'owner') return true;
  if (role === 'admin') return need !== 'manage';
  return false;
}

export async function onRequest(context) {
  const { request, env } = context;
  await initDB(env);
  const url = new URL(request.url);
  let p = url.pathname.replace(/^\/admin\/?/, '').replace(/\/$/, '');
  if (!p) p = 'index';
  const method = request.method;
  const ip = clientIp(request);

  if (p === 'login' && method === 'POST') {
    let body = {}; try { body = await request.json(); } catch(e){}
    const username = String(body.user || body.username || '').trim();
    const pass = String(body.password || '');
    let okUser = null;
    const a = await findAdmin(env, username);
    if (a && !a.disabled) {
      const storedHash = a.pass_hash || (a._pass ? await hashPass(a._pass, a.salt || 'x') : '');
      const salt = a.salt || 'x';
      if (await verifyPass(pass, salt, storedHash)) okUser = a;
    }
    await addAttempt(env, { id: uid(), username: username, ok: !!okUser, ip: ip, created_at: now() });
    if (!okUser) return json({ success:false, message:'账号或密码错误' }, 401);
    const token = await makeToken(okUser);
    await addAudit(env, { id: uid(), admin: okUser.username, action:'login', detail:'登录成功', created_at: now() });
    return json({ success:true, token: token, user: { id: okUser.id, username: okUser.username, role: okUser.role } });
  }

  const bearer = getBearer(request);
  const sess = await verifyToken(bearer);
  if (!sess) return json({ success:false, message:'登录已过期,请重新登录' }, 401);
  const me = await getAdminById(env, sess.id);
  if (!me || me.disabled) return json({ success:false, message:'账号已禁用' }, 403);

  if (p === 'me' && method === 'GET') {
    return json({ success:true, user:{ id: me.id, username: me.username, role: me.role } });
  }

  if (p === 'admins' && method === 'GET') {
    if (!roleCan(me.role, 'manage')) return json({ success:false, message:'无权限' }, 403);
    return json({ success:true, list: await listAdmins(env) });
  }

  if (p === 'admins' && method === 'POST') {
    if (!roleCan(me.role, 'manage')) return json({ success:false, message:'无权限' }, 403);
    let body = {}; try { body = await request.json(); } catch(e){}
    const username = String(body.username||'').trim();
    if (!username) return json({ success:false, message:'请输入账号' }, 400);
    if (await findAdmin(env, username)) return json({ success:false, message:'账号已存在' }, 400);
    const pass = String(body.password||'');
    if (pass.length < 6) return json({ success:false, message:'密码至少 6 位' }, 400);
    const role = body.role === 'admin' ? 'admin' : 'viewer';
    const h = await hashRandom(pass);
    const id = uid();
    await addAdmin(env, { id:id, username:username, salt:h.salt, pass_hash:h.hash, role:role });
    await addAudit(env, { id:uid(), admin:me.username, action:'admin_create', detail:'创建子账号 '+username+'('+role+')', created_at:now() });
    return json({ success:true, id:id });
  }

  let m;
  if ((m = p.match(/^admins\/([\w-]+)$/)) && method === 'POST') {
    if (!roleCan(me.role, 'manage')) return json({ success:false, message:'无权限' }, 403);
    const id = m[1];
    let body = {}; try { body = await request.json(); } catch(e){}
    const fields = {};
    if (body.role === 'admin' || body.role === 'viewer') fields.role = body.role;
    if (typeof body.disabled === 'boolean') fields.disabled = body.disabled ? 1 : 0;
    if (body.password) {
      if (String(body.password).length < 6) return json({ success:false, message:'密码至少 6 位' }, 400);
      const h = await hashRandom(String(body.password));
      fields.salt = h.salt; fields.pass_hash = h.hash;
    }
    if (Object.keys(fields).length) await updateAdmin(env, id, fields);
    await addAudit(env, { id:uid(), admin:me.username, action:'admin_update', detail:'修改子账号 '+id, created_at:now() });
    return json({ success:true });
  }

  if ((m = p.match(/^admins\/([\w-]+)$/)) && method === 'DELETE') {
    if (!roleCan(me.role, 'manage')) return json({ success:false, message:'无权限' }, 403);
    const id = m[1];
    if (id === me.id) return json({ success:false, message:'不能删除自己' }, 400);
    await deleteAdmin(env, id);
    await addAudit(env, { id:uid(), admin:me.username, action:'admin_delete', detail:'删除子账号 '+id, created_at:now() });
    return json({ success:true });
  }

  if (p === 'password' && method === 'POST') {
    let body = {}; try { body = await request.json(); } catch(e){}
    const pass = String(body.password||'');
    if (pass.length < 6) return json({ success:false, message:'密码至少 6 位' }, 400);
    const h = await hashRandom(pass);
    await updateAdmin(env, me.id, { salt: h.salt, pass_hash: h.hash });
    await addAudit(env, { id:uid(), admin:me.username, action:'password_change', detail:'修改密码', created_at:now() });
    return json({ success:true });
  }

  if (p === 'attempts' && method === 'GET') return json({ success:true, list: await listAttempts(env) });
  if (p === 'audit' && method === 'GET') return json({ success:true, list: await listAudit(env) });

  if (p === 'config' && method === 'GET') return json({ success:true, config: await readConfig(env), persisted: hasDB(env) });
  if (p === 'config' && method === 'POST') {
    if (!roleCan(me.role, 'manage')) return json({ success:false, message:'无权限' }, 403);
    let body = {}; try { body = await request.json(); } catch(e){}
    const cfg = await writeConfig(env, body.config || body);
    await addAudit(env, { id:uid(), admin:me.username, action:'config_update', detail:'修改站点配置', created_at:now() });
    return json({ success:true, config: cfg, persisted: hasDB(env) });
  }

  if (p === 'check' && method === 'GET') return json({ success:true, valid:true, role: me.role });

  if (p === 'index') return json({ success:true, name:'admin api', db: hasDB(env) ? 'd1' : 'memory' });

  return json({ success:false, message:'not found' }, 404);
}
