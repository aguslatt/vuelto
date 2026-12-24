// Conector de la web: le da a la página el mismo "claude.use(...)" que usa dentro de Claude,
// pero apoyado en este servidor (cuentas propias, datos por usuario e IA).
(() => {
  const api = async (method, url, body) => {
    let r;
    try { r = await fetch(url, { method, credentials: 'same-origin', headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined }); }
    catch (e) { throw { code: 'unavailable', message: 'Sin conexión.' }; }
    let j = {}; try { j = await r.json(); } catch (e) {}
    if (!r.ok) throw { code: j.code || (r.status === 401 ? 'session_expired' : r.status === 429 ? 'rate_limited' : r.status >= 500 ? 'unavailable' : 'failed'), message: j.error || 'No se pudo.', status: r.status };
    return j;
  };
  const wipeLocal = () => { try { for (const k of Object.keys(localStorage)) if (k.startsWith('vuelto.')) localStorage.removeItem(k); } catch (e) {} };

  let me = null, info = { ai: false, invite: false }, gotUser;
  const logged = new Promise(ok => { gotUser = ok; });
  const ready = api('GET', '/api/me').then(j => { info = j; if (j.user) enter(j.user, false); else showLogin(); }).catch(() => showLogin('No pude conectar con el servidor. Recargá la página.'));

  function enter(user, fresh) {
    let last = null; try { last = localStorage.getItem('vuelto.user'); } catch (e) {}
    if (last !== user.id) wipeLocal();
    try { localStorage.setItem('vuelto.user', user.id); } catch (e) {}
    me = user; const o = document.getElementById('loginGate'); if (o) o.remove();
    gotUser(user); accountBar(); trackUse();
  }
  // Cuenta qué secciones se usan (solo el nombre de la sección, nunca datos de gastos).
  function trackUse() {
    const send = k => { fetch('/api/event', { method: 'POST', credentials: 'same-origin', keepalive: true, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ k }) }).catch(() => {}); };
    const view = () => { const v = location.hash.slice(1); return ['gastos', 'ahorro', 'utiles', 'asesor'].includes(v) ? v : 'inicio'; };
    let last = Date.now(), cur = view(); send('entrada'); send(cur);
    window.addEventListener('hashchange', () => { const v = view(); if (v !== cur) { cur = v; send(v); } });
    document.addEventListener('visibilitychange', () => { if (document.hidden) last = Date.now(); else if (Date.now() - last > 1800e3) { last = Date.now(); send('entrada'); send(cur); } });
  }
  function accountBar() {
    const put = () => {
      const s = document.getElementById('status'); if (!s || document.getElementById('acctBar')) return;
      const d = document.createElement('div'); d.id = 'acctBar'; d.className = 'status';
      d.append('Entraste como ' + me.name + ' · ');
      const b = document.createElement('button'); b.type = 'button'; b.textContent = 'Cerrar sesión';
      b.style.cssText = 'background:none;border:0;padding:0;font:inherit;color:var(--accent);text-decoration:underline;cursor:pointer';
      b.onclick = async () => { try { await api('POST', '/api/logout', {}); } catch (e) {} wipeLocal(); location.reload(); };
      const n = document.createElement('div'); n.textContent = 'Quien administra la app ve cuándo la usás, qué secciones abrís y cuántos gastos anotás. En su panel no aparecen tus montos ni en qué gastás.'; n.style.cssText = 'margin-top:6px;font-size:12.5px';
      d.append(b, n); s.after(d);
    };
    document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', put) : put();
  }
  function showLogin(note) {
    const run = () => {
      if (document.getElementById('loginGate')) return;
      const g = document.createElement('div'); g.id = 'loginGate';
      g.innerHTML = '<style>#loginGate{position:fixed;inset:0;z-index:1000;background:var(--paper);display:grid;place-items:center;padding:20px;overflow:auto}#loginGate form{width:100%;max-width:380px;background:var(--card);border:1px solid var(--line);border-radius:28px;padding:26px 22px;display:flex;flex-direction:column;gap:14px}#loginGate h1{margin:0;font:800 40px/1 var(--font-display);letter-spacing:-.03em}#loginGate h1 i{font-style:normal;color:var(--accent)}#loginGate p{margin:0;color:var(--muted);font-size:15px}#loginGate label{display:flex;flex-direction:column;gap:6px;font-size:14px;color:var(--muted)}#loginGate label[hidden],#loginGate button[hidden],#loginGate p[hidden]{display:none}#loginGate input{font:inherit;font-size:16px;color:var(--ink);background:var(--paper);border:1px solid var(--line);border-radius:14px;padding:12px 14px}#loginGate button.go{font:700 16px var(--font-display);background:var(--accent);color:var(--accent-ink,#fff);border:0;border-radius:999px;padding:14px;cursor:pointer}#loginGate button.sw{background:none;border:0;font:inherit;color:var(--accent);text-decoration:underline;cursor:pointer;padding:6px}#loginGate .err{color:var(--over,#b00020);font-size:14.5px;min-height:1.2em}</style>' +
        '<form autocomplete="on"><h1>vuelto<i>.</i></h1><p id="lgSub"></p>' +
        '<label>Usuario<input id="lgUser" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="20" required></label>' +
        '<label>Contraseña<input id="lgPass" name="password" type="password" minlength="8" maxlength="200" required></label>' +
        '<label id="lgInvWrap" hidden>Código de invitación<input id="lgInv" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="64"></label>' +
        '<div class="err" id="lgErr" role="alert"></div><button class="go" id="lgGo" type="submit"></button><button class="sw" id="lgSw" type="button"></button><button class="sw" id="lgForgot" type="button">Olvidé mi usuario o contraseña</button><p id="lgHelp" hidden>Pedile un enlace para recuperar tu cuenta a la persona que te pasó la app. Con ese enlace ves tu usuario y elegís otra contraseña, sin perder tus gastos.</p></form>';
      document.body.append(g);
      const $ = id => document.getElementById(id); let mode = 'login';
      const paint = () => {
        const reg = mode === 'register';
        $('lgSub').textContent = reg ? 'Creá tu cuenta. Quien administra la app ve tu usuario, cuándo entrás, qué secciones usás y cuántos gastos anotás. En su panel no aparecen tus montos, en qué gastás ni tu contraseña.' : 'Entrá para ver tus gastos.';
        $('lgGo').textContent = reg ? 'Crear cuenta' : 'Entrar';
        $('lgSw').textContent = reg ? 'Ya tengo cuenta' : 'No tengo cuenta: crear una';
        $('lgPass').autocomplete = reg ? 'new-password' : 'current-password';
        $('lgInvWrap').hidden = !(reg && info.invite); $('lgInv').required = reg && info.invite;
        $('lgForgot').hidden = reg; $('lgHelp').hidden = true;
        $('lgErr').textContent = note || ''; note = '';
      };
      paint();
      $('lgForgot').onclick = () => { $('lgHelp').hidden = !$('lgHelp').hidden; };
      $('lgSw').onclick = () => { mode = mode === 'login' ? 'register' : 'login'; paint(); };
      g.querySelector('form').addEventListener('submit', async e => {
        e.preventDefault(); $('lgErr').textContent = ''; $('lgGo').disabled = true;
        try {
          const j = await api('POST', '/api/' + mode, { username: $('lgUser').value, password: $('lgPass').value, invite: $('lgInv').value });
          enter(j.user, true);
        } catch (err) { $('lgErr').textContent = err.message || 'No se pudo. Probá de nuevo.'; $('lgGo').disabled = false; }
      });
      $('lgUser').focus();
    };
    document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', run) : run();
  }

  // Base de datos: misma forma que usa la página (collection().onSnapshot y doc().set).
  let docs = {}, listeners = [], loaded = false;
  const emit = () => { const snap = { metadata: { fromCache: false }, docs: Object.keys(docs).map(id => ({ id, data: () => JSON.parse(JSON.stringify(docs[id])) })) }; listeners.forEach(l => l.next(snap)); };
  const pull = async () => {
    try {
      const j = await api('GET', '/api/data'), next = j.docs || {};
      if (!loaded || JSON.stringify(next) !== JSON.stringify(docs)) { docs = next; loaded = true; emit(); }
    } catch (e) {
      if (e.code === 'session_expired') { wipeLocal(); location.reload(); return; }
      if (!loaded) listeners.forEach(l => l.error && l.error(e));
    }
  };
  const db = {
    collection: () => ({ onSnapshot(next, error) { const l = { next, error }; listeners.push(l); logged.then(pull); return () => { listeners = listeners.filter(x => x !== l); }; } }),
    doc: path => ({ async set(data) { const key = path.split('/').pop(); await api('PUT', '/api/data/' + encodeURIComponent(key), { data }); docs[key] = JSON.parse(JSON.stringify(data)); } }),
  };
  // Trae cambios hechos desde otro dispositivo.
  setInterval(() => { if (me && loaded && !document.hidden) pull(); }, 30000);
  document.addEventListener('visibilitychange', () => { if (me && loaded && !document.hidden) pull(); });

  const sample = async (prompt, opts = {}) => {
    let r;
    try { r = await fetch('/api/ai', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prompt }), signal: opts.signal }); }
    catch (e) { throw { code: e && e.name === 'AbortError' ? 'cancelled' : 'unavailable' }; }
    let j = {}; try { j = await r.json(); } catch (e) {}
    if (!r.ok) throw { code: j.code || (r.status === 401 ? 'session_expired' : r.status === 429 ? 'rate_limited' : 'unavailable') };
    if (opts.onText) opts.onText({ text: j.text, delta: j.text });
    return { text: j.text };
  };

  window.claude = {
    use: async name => {
      if (name === 'db') return db;
      if (name === 'user') return { id: async () => (await logged).id };
      if (name === 'sample') { await ready; await logged; return info.ai ? sample : null; }
      if (name === 'sheet') return async url => api('POST', '/api/sheet', { url });
      if (name === 'rates') return async () => { await logged; return api('GET', '/api/rates'); };
      return null;
    },
  };
})();
