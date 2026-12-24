// Servidor de "vuelto": cuentas con usuario y contraseña, datos por usuario en Postgres
// y el análisis con IA de Juanfer (la clave de Anthropic vive solo acá, nunca en el navegador).
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');
const Anthropic = require('@anthropic-ai/sdk');

const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === 'production' || !!process.env.RENDER;
const INVITE = (process.env.INVITE_CODE || '').trim();
const ADMIN_KEY = (process.env.ADMIN_KEY || '').trim();
const AI_MODEL = process.env.AI_MODEL || 'claude-opus-5-6';
const AI_DAILY_LIMIT = +process.env.AI_DAILY_LIMIT || 20;
const SESSION_DAYS = 60;
const TODAY = "(now() at time zone 'America/Argentina/Buenos_Aires')::date"; // los días se cuentan en hora argentina

const dbUrl = process.env.DATABASE_URL;
if (!dbUrl) {
  // Sin base de datos configurada: avisar en la página en vez de caerse.
  console.error('Falta DATABASE_URL');
  require('http').createServer((req, res) => { res.writeHead(req.url === '/healthz' ? 200 : 503, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end(req.url === '/healthz' ? 'ok' : 'Falta configurar la base de datos (variable DATABASE_URL).'); }).listen(PORT);
  return;
}
const pool = new Pool({ connectionString: dbUrl, ssl: /localhost|127\.0\.0\.1|\/var\/run/.test(dbUrl) || process.env.PGSSL === 'off' ? false : { rejectUnauthorized: false }, max: 5 });
// Si se corta una conexión en reposo (por ejemplo, en un mantenimiento), seguir en vez de caerse.
pool.on && pool.on('error', e => console.error('Conexión a la base cortada:', e.message));
const ai = process.env.ANTHROPIC_API_KEY ? new Anthropic() : null;

async function migrate() {
  await pool.query(`
    create table if not exists users (id serial primary key, username text unique not null, pass_hash text not null, created_at timestamptz not null default now());
    create table if not exists sessions (token_hash text primary key, user_id int not null references users(id) on delete cascade, expires_at timestamptz not null);
    create table if not exists docs (user_id int not null references users(id) on delete cascade, key text not null, data jsonb not null, updated_at timestamptz not null default now(), primary key (user_id, key));
    create table if not exists ai_usage (user_id int not null references users(id) on delete cascade, day date not null, n int not null default 0, primary key (user_id, day));
    create table if not exists resets (token_hash text primary key, user_id int not null references users(id) on delete cascade, expires_at timestamptz not null);
    create table if not exists usage (user_id int not null references users(id) on delete cascade, day date not null, kind text not null, n int not null default 0, primary key (user_id, day, kind));
    alter table users add column if not exists last_seen timestamptz;
    update users u set last_seen = (select max(s.expires_at) - interval '${SESSION_DAYS} days' from sessions s where s.user_id = u.id) where u.last_seen is null;
  `);
}

// ---------- contraseñas y sesiones ----------
const scrypt = (pass, salt) => new Promise((ok, no) => crypto.scrypt(pass, salt, 64, (e, k) => e ? no(e) : ok(k)));
async function hashPass(pass) { const salt = crypto.randomBytes(16); return salt.toString('hex') + ':' + (await scrypt(pass, salt)).toString('hex'); }
async function checkPass(pass, stored) {
  const [s, h] = String(stored).split(':'); if (!s || !h) return false;
  const a = await scrypt(pass, Buffer.from(s, 'hex')), b = Buffer.from(h, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const sha = t => crypto.createHash('sha256').update(t).digest('hex');
const cookieOf = req => { const m = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.cookie || ''); return m ? m[1] : null; };
function setCookie(res, token, maxAge) {
  res.setHeader('Set-Cookie', 'sid=' + token + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + maxAge + (PROD ? '; Secure' : ''));
}
async function startSession(res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await pool.query("insert into sessions (token_hash, user_id, expires_at) values ($1, $2, now() + ($3 || ' days')::interval)", [sha(token), userId, String(SESSION_DAYS)]);
  await pool.query('update users set last_seen = now() where id = $1', [userId]);
  setCookie(res, token, SESSION_DAYS * 86400);
}
async function userOf(req) {
  const t = cookieOf(req); if (!t) return null;
  const r = await pool.query('select u.id, u.username from sessions s join users u on u.id = s.user_id where s.token_hash = $1 and s.expires_at > now()', [sha(t)]);
  return r.rows[0] || null;
}

// Freno simple contra adivinar contraseñas o crear cuentas en masa (en memoria).
const hits = new Map();
function limited(key, max, ms) {
  const now = Date.now(), h = (hits.get(key) || []).filter(t => now - t < ms);
  if (h.length >= max) { hits.set(key, h); return true; }
  h.push(now); hits.set(key, h); return false;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some(t => now - t < 3600e3)) hits.delete(k); }, 600e3).unref();

// ---------- app ----------
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});
app.use(express.json({ limit: '600kb' }));
// Los cambios solo se aceptan desde la propia página (defensa contra pedidos desde otros sitios).
app.use('/api', (req, res, next) => {
  if (req.method === 'GET') return next();
  const origin = req.headers.origin;
  if (origin) { try { if (new URL(origin).host !== req.headers.host) return res.status(403).json({ error: 'origen no permitido' }); } catch (e) { return res.status(403).json({ error: 'origen no permitido' }); } }
  if (!req.is('application/json')) return res.status(415).json({ error: 'formato no permitido' });
  next();
});
const wrap = fn => (req, res) => fn(req, res).catch(e => { console.error(e); if (!res.headersSent) res.status(500).json({ error: 'Algo falló en el servidor. Probá de nuevo.' }); });
const auth = fn => wrap(async (req, res) => { const u = await userOf(req); if (!u) return res.status(401).json({ error: 'Iniciá sesión de nuevo.' }); req.user = u; return fn(req, res); });

const cleanUser = s => String(s || '').trim().toLowerCase();
app.get('/api/me', wrap(async (req, res) => {
  const u = await userOf(req);
  if (u) await pool.query("update users set last_seen = now() where id = $1 and (last_seen is null or last_seen < now() - interval '10 minutes')", [u.id]);
  res.json({ user: u ? { id: 'u' + u.id, name: u.username } : null, ai: !!ai, invite: !!INVITE });
}));
app.post('/api/register', wrap(async (req, res) => {
  if (limited('reg:' + req.ip, 8, 3600e3)) return res.status(429).json({ error: 'Demasiados intentos. Probá de nuevo más tarde.' });
  const username = cleanUser(req.body.username), password = String(req.body.password || '');
  if (INVITE) {
    const a = Buffer.from(sha(String(req.body.invite || '').trim())), b = Buffer.from(sha(INVITE));
    if (!crypto.timingSafeEqual(a, b)) return res.status(403).json({ error: 'El código de invitación no es correcto.' });
  }
  if (!/^[a-z0-9_.]{3,20}$/.test(username)) return res.status(400).json({ error: 'El usuario tiene que tener entre 3 y 20 letras, números, puntos o guiones bajos.' });
  if (password.length < 8 || password.length > 200) return res.status(400).json({ error: 'La contraseña tiene que tener al menos 8 caracteres.' });
  const r = await pool.query('insert into users (username, pass_hash) values ($1, $2) on conflict (username) do nothing returning id', [username, await hashPass(password)]);
  if (!r.rows[0]) return res.status(409).json({ error: 'Ese usuario ya existe. Elegí otro.' });
  await startSession(res, r.rows[0].id);
  res.json({ user: { id: 'u' + r.rows[0].id, name: username } });
}));
app.post('/api/login', wrap(async (req, res) => {
  const username = cleanUser(req.body.username), password = String(req.body.password || '').slice(0, 200);
  if (limited('login:' + req.ip + ':' + username, 10, 900e3)) return res.status(429).json({ error: 'Demasiados intentos. Esperá unos minutos y probá de nuevo.' });
  const r = await pool.query('select id, pass_hash from users where username = $1', [username]);
  const ok = r.rows[0] ? await checkPass(password, r.rows[0].pass_hash) : (await hashPass(password), false);
  if (!ok) return res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
  await startSession(res, r.rows[0].id);
  res.json({ user: { id: 'u' + r.rows[0].id, name: username } });
}));
app.post('/api/logout', wrap(async (req, res) => {
  const t = cookieOf(req); if (t) await pool.query('delete from sessions where token_hash = $1', [sha(t)]);
  setCookie(res, '', 0); res.json({ ok: true });
}));

// Datos: cada usuario solo lee y escribe sus propios documentos.
app.get('/api/data', auth(async (req, res) => {
  const r = await pool.query('select key, data from docs where user_id = $1', [req.user.id]);
  res.setHeader('Cache-Control', 'no-store');
  res.json({ docs: Object.fromEntries(r.rows.map(x => [x.key, x.data])) });
}));
app.put('/api/data/:key', auth(async (req, res) => {
  const key = req.params.key, data = req.body && req.body.data;
  if (!/^(settings|m\d{4}-\d{2})$/.test(key)) return res.status(400).json({ error: 'documento no válido' });
  if (!data || typeof data !== 'object' || Array.isArray(data)) return res.status(400).json({ error: 'datos no válidos' });
  await pool.query('insert into docs (user_id, key, data) values ($1, $2, $3) on conflict (user_id, key) do update set data = excluded.data, updated_at = now()', [req.user.id, key, JSON.stringify(data)]);
  res.json({ ok: true });
}));

// ---------- recuperar la cuenta ----------
// La administradora genera un enlace de un solo uso (vence en 24 horas). Con ese enlace
// la persona ve su usuario y elige otra contraseña. Nadie puede ver las contraseñas.
const TOKEN = /^[a-f0-9]{64}$/;
app.post('/api/recover/check', wrap(async (req, res) => {
  if (limited('rec:' + req.ip, 30, 900e3)) return res.status(429).json({ error: 'Demasiados intentos. Esperá unos minutos.' });
  const t = String(req.body.token || '');
  const r = TOKEN.test(t) ? await pool.query('select u.username from resets r join users u on u.id = r.user_id where r.token_hash = $1 and r.expires_at > now()', [sha(t)]) : { rows: [] };
  if (!r.rows[0]) return res.status(404).json({ error: 'Este enlace ya se usó o venció. Pedí uno nuevo.' });
  res.json({ username: r.rows[0].username });
}));
app.post('/api/recover', wrap(async (req, res) => {
  if (limited('rec:' + req.ip, 30, 900e3)) return res.status(429).json({ error: 'Demasiados intentos. Esperá unos minutos.' });
  const t = String(req.body.token || ''), password = String(req.body.password || '');
  if (password.length < 8 || password.length > 200) return res.status(400).json({ error: 'La contraseña tiene que tener al menos 8 caracteres.' });
  const hash = await hashPass(password);
  const r = TOKEN.test(t) ? await pool.query('delete from resets where token_hash = $1 and expires_at > now() returning user_id', [sha(t)]) : { rows: [] };
  if (!r.rows[0]) return res.status(404).json({ error: 'Este enlace ya se usó o venció. Pedí uno nuevo.' });
  const id = r.rows[0].user_id;
  await pool.query('update users set pass_hash = $1 where id = $2', [hash, id]);
  await pool.query('delete from sessions where user_id = $1', [id]);
  await pool.query('delete from resets where user_id = $1', [id]);
  await startSession(res, id);
  res.json({ ok: true });
}));

// ---------- panel de administración (/admin) ----------
// Se entra con ADMIN_KEY, que vive solo en las variables de entorno. Muestra usuarios y fechas, nunca gastos.
const ADMIN_DAYS = 7;
const sign = v => crypto.createHmac('sha256', ADMIN_KEY).update('admin:' + v).digest('hex');
const same = (a, b) => crypto.timingSafeEqual(Buffer.from(sha(a)), Buffer.from(sha(b)));
function adminCookie(res, value, maxAge) {
  res.setHeader('Set-Cookie', 'adm=' + value + '; Path=/api/admin; HttpOnly; SameSite=Strict; Max-Age=' + maxAge + (PROD ? '; Secure' : ''));
}
function isAdmin(req) {
  if (!ADMIN_KEY) return false;
  const m = /(?:^|;\s*)adm=(\d{10,16})\.([a-f0-9]{64})/.exec(req.headers.cookie || '');
  return !!m && +m[1] > Date.now() && same(m[2], sign(m[1]));
}
const admin = fn => wrap(async (req, res) => { res.setHeader('Cache-Control', 'no-store'); if (!isAdmin(req)) return res.status(401).json({ error: 'Entrá con la clave de administración.' }); return fn(req, res); });
app.post('/api/admin/login', wrap(async (req, res) => {
  if (!ADMIN_KEY) return res.status(503).json({ error: 'Falta configurar ADMIN_KEY en Render.' });
  if (limited('adm:' + req.ip, 10, 900e3)) return res.status(429).json({ error: 'Demasiados intentos. Esperá unos minutos.' });
  if (!same(String(req.body.key || '').trim(), ADMIN_KEY)) return res.status(401).json({ error: 'La clave no es correcta.' });
  const exp = String(Date.now() + ADMIN_DAYS * 864e5);
  adminCookie(res, exp + '.' + sign(exp), ADMIN_DAYS * 86400);
  res.json({ ok: true });
}));
app.post('/api/admin/logout', (req, res) => { adminCookie(res, '', 0); res.json({ ok: true }); });
// Métricas: cantidades y días. No devuelve montos, categorías ni descripciones de gastos.
app.get('/api/admin/stats', admin(async (req, res) => {
  const items = "(select d.user_id, count(*)::int n from docs d, jsonb_object_keys(case when jsonb_typeof(d.data->'items') = 'object' then d.data->'items' else '{}'::jsonb end) k where d.key like 'm%' group by d.user_id)";
  const has = (f, t) => "count(*) filter (where jsonb_typeof(data->'" + f + "') = '" + t + "'" + (t === 'array' ? " and jsonb_array_length(case when jsonb_typeof(data->'" + f + "') = 'array' then data->'" + f + "' else '[]'::jsonb end) > 0" : '') + ')::int';
  const [a, days, secs, feats, people] = await Promise.all([
    pool.query('select (select count(*)::int from users) total, (select count(*)::int from users where created_at > now() - interval \'7 days\') nuevos, (select count(distinct user_id)::int from usage where day = ' + TODAY + ') hoy, (select count(distinct user_id)::int from usage where day > ' + TODAY + ' - 7) semana, (select count(*)::int from (select user_id from usage where day > ' + TODAY + ' - 30 group by user_id having count(distinct day) > 1) x) vuelven, (select coalesce(sum(n), 0)::int from ' + items + ' i) gastos, (select coalesce(sum(n), 0)::int from ai_usage where day > ' + TODAY + ' - 30) ia, (select to_char(min(day), \'YYYY-MM-DD\') from usage) desde'),
    pool.query("select to_char(g, 'YYYY-MM-DD') as day, (select count(distinct user_id)::int from usage u where u.day = g::date) n from generate_series(" + TODAY + ' - 29, ' + TODAY + ", interval '1 day') g order by g"),
    pool.query("select kind, sum(n)::int n, count(distinct user_id)::int people from usage where kind <> 'entrada' and day > " + TODAY + ' - 30 group by kind'),
    pool.query('select ' + has('income', 'number') + ' ingresos, ' + has('saveGoal', 'number') + ' ahorro, ' + has('goals', 'array') + ' metas, ' + has('cats', 'array') + ' categorias, ' + has('avatar', 'string') + " foto from docs where key = 'settings'"),
    pool.query('select u.id, u.username, u.created_at, u.last_seen, coalesce((select count(distinct day)::int from usage where user_id = u.id and day > ' + TODAY + ' - 30), 0) dias, coalesce(i.n, 0) gastos, coalesce((select sum(n)::int from ai_usage where user_id = u.id and day > ' + TODAY + ' - 30), 0) ia from users u left join ' + items + ' i on i.user_id = u.id order by u.last_seen desc nulls last'),
  ]);
  res.json({ totals: a.rows[0], days: days.rows, sections: secs.rows, features: feats.rows[0], users: people.rows });
}));
app.post('/api/admin/reset', admin(async (req, res) => {
  const id = Number(req.body.id);
  if (!Number.isInteger(id) || id < 1 || id > 2147483647) return res.status(400).json({ error: 'Usuario no válido.' });
  const u = await pool.query('select username from users where id = $1', [id]);
  if (!u.rows[0]) return res.status(404).json({ error: 'Ese usuario no existe.' });
  const token = crypto.randomBytes(32).toString('hex');
  await pool.query('delete from resets where user_id = $1 or expires_at < now()', [id]);
  await pool.query("insert into resets (token_hash, user_id, expires_at) values ($1, $2, now() + interval '24 hours')", [sha(token), id]);
  // El token va después del # para que no quede en los registros del servidor.
  res.json({ username: u.rows[0].username, path: '/recuperar#' + token });
}));

// Uso de la app: solo qué sección se abrió y qué día. Nunca montos ni descripciones.
const KINDS = ['entrada', 'inicio', 'gastos', 'ahorro', 'utiles', 'asesor'];
app.post('/api/event', auth(async (req, res) => {
  const k = String(req.body.k || '');
  if (!KINDS.includes(k)) return res.status(400).json({ error: 'evento no válido' });
  if (!limited('ev:' + req.user.id, 300, 3600e3)) await pool.query('insert into usage (user_id, day, kind, n) values ($1, ' + TODAY + ', $2, 1) on conflict (user_id, day, kind) do update set n = usage.n + 1', [req.user.id, k]);
  res.json({ ok: true });
}));

// IA de Juanfer. El texto que arma la página llega como mensaje del usuario;
// las reglas de comportamiento las fija el servidor.
const SYSTEM = 'Sos Juanfer, el asistente de una app argentina de control de gastos personales. Hablás en español rioplatense, cercano y directo, y solo ayudás con la plata de quien te escribe: sus gastos, su presupuesto, sus ahorros y sus metas, a partir de los números que vienen en el mensaje. Si te piden otra cosa, decí en una línea que solo podés ayudar con eso. Respondé corto, en texto plano y sin markdown.';
app.post('/api/ai', auth(async (req, res) => {
  if (!ai) return res.status(503).json({ code: 'sampling_disabled', error: 'La IA no está configurada.' });
  const prompt = String(req.body.prompt || '');
  if (!prompt.trim() || prompt.length > 20000) return res.status(400).json({ code: 'invalid_argument', error: 'pedido no válido' });
  const u = await pool.query('insert into ai_usage (user_id, day, n) values ($1, ' + TODAY + ', 1) on conflict (user_id, day) do update set n = ai_usage.n + 1 returning n', [req.user.id]);
  if (u.rows[0].n > AI_DAILY_LIMIT) return res.status(429).json({ code: 'rate_limited', error: 'Llegaste al límite de hoy.' });
  try {
    const msg = await ai.beta.messages.create({
      model: AI_MODEL,
      max_tokens: 4000,
      output_config: { effort: 'low' },
      betas: ['server-side-fallback-2026-07-01'],
      fallbacks: 'default',
      system: SYSTEM,
      messages: [{ role: 'user', content: prompt }],
    });
    if (msg.stop_reason === 'refusal') return res.status(422).json({ code: 'refused', error: 'No pude responder eso.' });
    const text = msg.content.filter(b => b.type === 'text').map(b => b.text).join('').trim();
    res.json({ text });
  } catch (e) {
    if (e instanceof Anthropic.RateLimitError) return res.status(429).json({ code: 'rate_limited', error: 'Mucho uso ahora mismo.' });
    if (e instanceof Anthropic.AuthenticationError || e instanceof Anthropic.PermissionDeniedError) { console.error('Clave de Anthropic rechazada:', e.status); return res.status(503).json({ code: 'sampling_disabled', error: 'La IA no está disponible.' }); }
    if (e instanceof Anthropic.APIError) { console.error('Error de la API de Anthropic:', e.status, e.message); return res.status(502).json({ code: 'unavailable', error: 'La IA no respondió.' }); }
    throw e;
  }
}));
// Planilla de Google Sheets por enlace: el servidor arma la dirección de descarga solo con el
// identificador de la hoja, así no se puede usar para pedir otras páginas.
app.post('/api/sheet', auth(async (req, res) => {
  if (limited('sheet:' + req.user.id, 20, 3600e3)) return res.status(429).json({ code: 'rate_limited', error: 'Demasiados intentos. Probá más tarde.' });
  const url = String(req.body.url || ''), m = /docs\.google\.com\/spreadsheets\/d\/([A-Za-z0-9_-]{20,80})/.exec(url), gid = /[#?&]gid=(\d{1,12})/.exec(url);
  if (!m || /\/d\/e\//.test(url)) return res.status(400).json({ code: 'invalid_argument', error: 'Ese enlace no es de una planilla de Google Sheets.' });
  let r;
  try { r = await fetch('https://docs.google.com/spreadsheets/d/' + m[1] + '/export?format=csv' + (gid ? '&gid=' + gid[1] : ''), { signal: AbortSignal.timeout(15000) }); }
  catch (e) { return res.status(502).json({ code: 'unavailable', error: 'No pude abrir la planilla.' }); }
  if (!r.ok || !/text\/csv/.test(r.headers.get('content-type') || '')) return res.status(403).json({ code: 'private', error: 'La planilla no está compartida con el enlace.' });
  const csv = await r.text();
  if (csv.length > 5e6) return res.status(413).json({ code: 'too_large', error: 'La planilla es muy grande.' });
  res.json({ csv });
}));

// Cotizaciones: se piden a DolarApi.com y se guardan unas horas para no consultar en cada visita.
const RATES_TTL = 3 * 3600e3;
let ratesCache = null, ratesAt = 0, ratesBusy = null;
async function loadRates() {
  const get = async u => { const r = await fetch(u, { signal: AbortSignal.timeout(8000) }); if (!r.ok) throw new Error('cotizaciones ' + r.status); return r.json(); };
  const [dol, cot] = await Promise.all([get('https://dolarapi.com/v1/dolares'), get('https://dolarapi.com/v1/cotizaciones')]);
  const out = [], add = (id, n, sym, row) => { const v = row && +row.venta; if (v > 0 && isFinite(v)) out.push({ id, n, sym, v: Math.round(v * 100) / 100 }); };
  const casa = c => dol.find(x => x.casa === c), mon = m => cot.find(x => x.moneda === m);
  add('usd', 'Dólar oficial', 'US$', casa('oficial')); add('usdblue', 'Dólar blue', 'US$', casa('blue')); add('usdmep', 'Dólar MEP', 'US$', casa('bolsa')); add('usdtarjeta', 'Dólar tarjeta', 'US$', casa('tarjeta'));
  add('eur', 'Euro', '€', mon('EUR')); add('brl', 'Real', 'R$', mon('BRL')); add('uyu', 'Peso uruguayo', '$U', mon('UYU')); add('clp', 'Peso chileno', 'CLP$', mon('CLP'));
  if (!out.length) throw new Error('cotizaciones vacías');
  return { updated: new Date().toISOString(), rates: out };
}
app.get('/api/rates', auth(async (req, res) => {
  if (!ratesCache || Date.now() - ratesAt > RATES_TTL) {
    ratesBusy = ratesBusy || loadRates().then(r => { ratesCache = r; ratesAt = Date.now(); }).catch(e => console.error('No pude traer cotizaciones:', e.message)).finally(() => { ratesBusy = null; });
    await ratesBusy;
  }
  if (!ratesCache) return res.status(503).json({ code: 'unavailable', error: 'Sin cotizaciones por ahora.' });
  res.setHeader('Cache-Control', 'no-store'); res.json(ratesCache);
}));
app.use('/api', (req, res) => res.status(404).json({ error: 'no existe' }));

// La página: el mismo index.html de siempre con el conector (shim.js) cargado antes.
// Ícono y nombre para "Agregar a inicio" (iPhone y Android). Van acá para que no se pierdan si se reemplaza index.html.
const HEAD = '<link rel="icon" href="/icons/favicon.svg" type="image/svg+xml">\n<link rel="icon" href="/icons/icon-192.png" type="image/png" sizes="192x192">\n<link rel="apple-touch-icon" href="/icons/apple-touch-icon.png">\n<link rel="manifest" href="/manifest.webmanifest">\n<meta name="apple-mobile-web-app-title" content="vuelto">\n<meta name="application-name" content="vuelto">\n<meta name="theme-color" content="#D8121F">\n';
const MANIFEST = { id: '/', name: 'vuelto', short_name: 'vuelto', description: 'Controlá tus gastos del mes.', lang: 'es-AR', start_url: '/', scope: '/', display: 'standalone', background_color: '#F4F1F1', theme_color: '#D8121F', icons: [
  { src: '/icons/icon-192.png', sizes: '192x192', type: 'image/png' },
  { src: '/icons/icon-512.png', sizes: '512x512', type: 'image/png' },
  { src: '/icons/icon-maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
] };
const page = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8').replace('<script>', '<script src="/shim.js"></script>\n<script>').replace('</title>', '</title>\n' + HEAD);
const shim = fs.readFileSync(path.join(__dirname, 'shim.js'), 'utf8');
app.get('/shim.js', (req, res) => res.type('js').setHeader('Cache-Control', 'no-cache').send(shim));
app.use('/icons', express.static(path.join(__dirname, 'icons'), { maxAge: '1d' }));
app.get('/apple-touch-icon.png', (req, res) => res.sendFile(path.join(__dirname, 'icons', 'apple-touch-icon.png')));
app.get('/manifest.webmanifest', (req, res) => res.type('application/manifest+json').send(JSON.stringify(MANIFEST)));
app.get('/healthz', (req, res) => res.send('ok'));
for (const f of ['admin', 'recuperar']) app.get('/' + f, (req, res) => { res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Robots-Tag', 'noindex'); res.sendFile(path.join(__dirname, 'pages', f + '.html')); });
app.get('/', (req, res) => res.type('html').setHeader('Cache-Control', 'no-cache').send(page));
app.use((req, res) => res.redirect('/'));

migrate().then(() => app.listen(PORT, () => console.log('vuelto escuchando en ' + PORT + (ai ? '' : ' (sin IA: falta ANTHROPIC_API_KEY)')))).catch(e => { console.error('No pude preparar la base de datos:', e); process.exit(1); });
