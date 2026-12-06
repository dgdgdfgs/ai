const UPSTREAM = 'https://xiaozhi.me';

const LOGIN_PATHS = {
  '/api/auth/login': 'password',
  '/api/auth/phone-login': 'sms'
};

const now = () => Date.now();
const uid = () => crypto.randomUUID().replace(/-/g, '');

function parseJSON(text) {
  try { return JSON.parse(text); } catch (e) { return null; }
}

async function saveLoginLog(env, rec) {
  if (!env || !env.DB) return;
  await env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS login_logs (id TEXT PRIMARY KEY, kind TEXT, method TEXT, account TEXT, phone TEXT, ok INTEGER, reason TEXT, ip TEXT, ua TEXT, created_at INTEGER)'
  ).run();
  await env.DB.prepare(
    'INSERT INTO login_logs (id,kind,method,account,phone,ok,reason,ip,ua,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)'
  ).bind(uid(), 'user', rec.method, rec.account, rec.phone, rec.ok ? 1 : 0, rec.reason, rec.ip, rec.ua, now()).run();
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const target = UPSTREAM + url.pathname + url.search;

  const headers = new Headers();
  const ct = request.headers.get('Content-Type');
  if (ct) headers.set('Content-Type', ct);
  const auth = request.headers.get('Authorization');
  if (auth) headers.set('Authorization', auth);
  const cookie = request.headers.get('Cookie');
  if (cookie) headers.set('Cookie', cookie);
  headers.set('Accept', request.headers.get('Accept') || 'application/json');
  headers.set('User-Agent', request.headers.get('User-Agent') || 'Mozilla/5.0');

  const init = { method: request.method, headers, redirect: 'manual' };
  if (!['GET', 'HEAD'].includes(request.method)) {
    init.body = await request.arrayBuffer();
  }

  const loginMethod = request.method === 'POST' ? LOGIN_PATHS[url.pathname] : undefined;
  let reqBody = {};
  if (loginMethod && init.body) {
    reqBody = parseJSON(new TextDecoder().decode(init.body)) || {};
  }

  try {
    const resp = await fetch(target, init);
    const buf = await resp.arrayBuffer();
    const out = new Headers();
    const ctype = resp.headers.get('Content-Type') || '';
    if (ctype) out.set('Content-Type', ctype);
    out.set('Cache-Control', 'no-store');
    try {
      if (typeof resp.headers.getSetCookie === 'function') {
        for (const v of resp.headers.getSetCookie()) out.append('Set-Cookie', v);
      } else {
        const c = resp.headers.get('set-cookie');
        if (c) out.append('Set-Cookie', c);
      }
    } catch (e) {}

    if (loginMethod) {
      try {
        const data = parseJSON(new TextDecoder().decode(buf)) || {};
        // 上游结构可能是 {success, data:{token}}，也可能直接顶层返回 token，两种都要兼容
        const inner = (data.data && typeof data.data === 'object') ? data.data : {};
        const pick = (o) => o.token || o.access_token || (o.user && o.user.token);
        const token = pick(data) || pick(inner);
        const ok = resp.ok && !!token && data.success !== false;

        const user = data.user || inner.user || {};
        const phoneIn = String(reqBody.phone || '').replace(/\s/g, '');
        const phoneUp = user.phone || user.mobile;
        const rec = {
          method: loginMethod,
          account: loginMethod === 'sms' ? phoneIn : String(reqBody.username || reqBody.user || '').trim().slice(0, 64),
          phone: loginMethod === 'sms' ? phoneIn : String(phoneUp || inner.phone || data.phone || '').replace(/\s/g, ''),
          ok,
          reason: ok ? '登录成功' : String(data.message || ('HTTP ' + resp.status)).slice(0, 200),
          ip: (request.headers.get('CF-Connecting-IP') || '').slice(0, 64),
          ua: (request.headers.get('User-Agent') || '').slice(0, 200)
        };
        const p = saveLoginLog(env, rec).catch(() => {});
        if (context.waitUntil) context.waitUntil(p); else await p;
      } catch (e) {}
    }

    return new Response(buf, { status: resp.status, headers: out });
  } catch (e) {
    return new Response(JSON.stringify({ success: false, message: '代理失败: ' + String(e) }), {
      status: 502,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
  }
}