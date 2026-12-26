'use strict';
// Universal Clipboard client. Runs as the Android/web PWA and inside the desktop (Tauri) app.
// All clipboard content is encrypted here (AES-GCM) before it leaves the device.

const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const TAURI = window.__TAURI__;
// Android app: the same UI inside a WebView, with a native bridge for what a browser can't do
const ANDROID = window.UcbAndroid;
const enc = new TextEncoder(), dec = new TextDecoder();
const CHUNK = 4 << 20, MB = 1 << 20, TEXT_MAX = 1 << 20;
const isAndroid = /Android/i.test(navigator.userAgent);

// ---------- persistence (per-device, never shared) ----------
const store = {
  get(k, d) { try { const v = localStorage.getItem('ucb.' + k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('ucb.' + k, JSON.stringify(v)); } catch {} },
  del(k) { try { localStorage.removeItem('ucb.' + k); } catch {} },
};
const DEFAULTS = {
  sync: true, autoSend: true, readOnOpen: !!window.UcbAndroid, bgSend: true, notify: true, autoClip: !!window.UcbAndroid, images: true, files: true, fileMB: 25,
  exclude: '', theme: 'dark', autostart: true, autoUpdate: true,
  // Ctrl+Alt+V pastes the newest item right away; Ctrl+Alt+C copies the selection into the shared buffer;
  // Win+Alt+V opens the history
  hotkeys: [{ keys: 'Ctrl+Alt+V', on: true, action: 'paste' }, { keys: 'Ctrl+Alt+C', on: true, action: 'copy' }, { keys: 'Super+Alt+V', on: true, action: 'open' }],
};
const opt = { ...DEFAULTS, ...store.get('opt', {}) };
const saveOpt = () => { store.set('opt', opt); pushAndroidSession(); };
// the Android background service gets the session too (same device, same key)
function pushAndroidSession() {
  if (!ANDROID) return;
  try {
    ANDROID.setSession(JSON.stringify(S && S.token ? { loggedIn: true, server: S.server, token: S.token, key: S.key, deviceId: S.deviceId, autoClip: opt.autoClip && opt.sync, bgSend: opt.bgSend && opt.sync, notify: opt.notify, autoUpdate: opt.autoUpdate } : { loggedIn: false }));
  } catch {}
}
// dark is the default; a user who picked a theme (even "system") keeps their choice
if (!store.get('themeChosen', false)) opt.theme = 'dark';
opt.hotkeys.forEach((hk, i) => { hk.action ||= i === 0 ? 'paste' : 'open'; }); // settings saved before actions existed
if (!opt.hotkeys.some((hk) => hk.action === 'copy')) opt.hotkeys.splice(1, 0, { keys: 'Ctrl+Alt+C', on: true, action: 'copy' });
let S = store.get('session', null); // {server, token, deviceId, username, key}
// Android app: the UI now ships inside the APK; pick up the session older versions handed to the app
if (!S && window.UcbAndroid && window.UcbAndroid.savedSession) {
  try { const j = JSON.parse(window.UcbAndroid.savedSession()); if (j.token) S = { ...j, username: '' }; } catch {}
}

// ---------- native bridge (desktop only) ----------
const native = TAURI && {
  call: (cmd, args, options) => TAURI.core.invoke(cmd, args, options),
  on: (ev, fn) => TAURI.event.listen(ev, (e) => fn(e.payload)),
  info: null,
};

// ---------- crypto ----------
const b64 = {
  enc(u8) { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); },
  dec(s) { const b = atob(s), u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; },
};
const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
const bytes = (x) => (typeof x === 'string' ? enc.encode(x) : x);
async function hmac(key, data) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, bytes(data)));
}
const aesKey = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function seal(key, data, aad) {
  const iv = rnd(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, bytes(data)));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return out;
}
async function unseal(key, data, aad) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.subarray(0, 12), additionalData: enc.encode(aad) }, key, data.subarray(12)));
}
// Password → master key (PBKDF2, 600k) → separate auth key (sent to server) and wrap key (never leaves the device).
async function deriveFromPassword(user, pass) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  const master = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('ucb:' + user.trim().toLowerCase()), iterations: 600000 }, base, 256));
  return { authKey: hex(await hmac(master, 'ucb-auth')), wrapKey: await aesKey(await hmac(master, 'ucb-wrap')) };
}
let vault = null; // {aes, hashKey}
async function openVault(rawKey) { vault = { aes: await aesKey(rawKey), hashKey: await hmac(rawKey, 'ucb-hash') }; }
const textHash = async (t) => hex(await hmac(vault.hashKey, 'text\0' + t));
// Content hash for blobs: HMAC over kind, name, size and SHA-256 of every chunk (works for files we stream).
async function blobHash(kind, name, src) {
  const parts = [`${kind}\0${name}\0${src.size}`];
  for (let i = 0; i < src.chunks; i++) parts.push(hex(new Uint8Array(await crypto.subtle.digest('SHA-256', await src.read(i)))));
  return hex(await hmac(vault.hashKey, parts.join('\0')));
}
// Pairing code: 80 random bits in Crockford base32.
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
function codeEncode(u8) { let bits = '', out = ''; for (const b of u8) bits += b.toString(2).padStart(8, '0'); for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5), 2)]; return out.match(/.{4}/g).join('-'); }
function codeDecode(s) {
  s = s.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (!/^[0-9A-HJKMNP-TV-Z]{16}$/.test(s)) return null;
  const bits = [...s].map((c) => B32.indexOf(c).toString(2).padStart(5, '0')).join('');
  return new Uint8Array(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
}
async function pairKeys(secret) {
  return { id: hex(new Uint8Array(await crypto.subtle.digest('SHA-256', secret))).slice(0, 32), key: await aesKey(await hmac(secret, 'ucb-pair')) };
}

// ---------- server API ----------
const ERRORS = {
  'wrong username or password': 'Неправильне ім\'я або пароль',
  'username is taken': 'Це ім\'я вже зайняте',
  'registration is closed on this server': 'Реєстрація на цьому сервері закрита',
  'code is wrong or expired': 'Код неправильний або вже недійсний',
  'too many attempts, wait a minute': 'Забагато спроб, зачекайте хвилину',
  'storage quota exceeded; delete old items or ask the admin for more': 'Ваше сховище на сервері заповнене — видаліть старі елементи або попросіть адміна збільшити ліміт',
  'you cannot delete your own account': 'Свій обліковий запис видалити не можна',
  'admin only': 'Лише для адміністратора',
};
async function api(method, path, body, raw, server = S && S.server) {
  const headers = {};
  if (S && S.token) headers.Authorization = 'Bearer ' + S.token;
  if (body && !raw) headers['Content-Type'] = 'application/json';
  const r = await fetch(server + path, { method, headers, body: raw ? body : body ? JSON.stringify(body) : undefined });
  if (r.status === 401 && S && S.token && !path.startsWith('/api/login')) { onRevoked(); throw new Error('Пристрій від\'єднано'); }
  if (!r.ok) {
    let m = ''; try { m = (await r.json()).error; } catch {}
    const big = /item is larger than your limit of (\d+) MB/.exec(m || '');
    const e = new Error(big ? `Елемент більший за ваш ліміт ${big[1]} МБ` : ERRORS[m] || m || `Помилка сервера (${r.status})`); e.status = r.status; throw e;
  }
  if (r.status === 204) return null;
  return (r.headers.get('content-type') || '').includes('json') ? r.json() : new Uint8Array(await r.arrayBuffer());
}
function normServer(s) {
  s = s.trim().replace(/\/+$/, '');
  if (!s) return '';
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  try { const u = new URL(s); return u.origin + u.pathname.replace(/\/+$/, ''); } catch { return ''; }
}
const host = (s) => { try { return new URL(s).host; } catch { return s; } };

// ---------- state ----------
const items = new Map(); // id → server item + decrypted meta `m`
let seq = 0, devices = new Map(), me = null, lastWritten = '', filter = 'all', selIdx = 0, visible = [];
const uploads = new Map(); // id → progress 0..1 (local uploads in flight)
const pendingLarge = []; // big files copied here, waiting for an explicit "send"
const outbox = []; // tasks that failed while offline
let ws = null, wsBackoff = 1000, connState = 'connecting';

// ---------- small DOM helpers ----------
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false && c !== '') el.append(c);
  return el;
}
const ICONS = {
  text: 'M5 5h14v2H5zm0 4h14v2H5zm0 4h14v2H5zm0 4h9v2H5z',
  link: 'M10.6 13.4a1 1 0 0 1 0-1.4l3-3a1 1 0 1 1 1.4 1.4l-3 3a1 1 0 0 1-1.4 0ZM8.5 18.5a3.5 3.5 0 0 1-2.5-6l2.3-2.3 1.4 1.4-2.3 2.3a1.5 1.5 0 0 0 2.1 2.1l2.3-2.3 1.4 1.4-2.3 2.3a3.5 3.5 0 0 1-2.4 1.1Zm7.2-4.7-1.4-1.4 2.3-2.3a1.5 1.5 0 0 0-2.1-2.1l-2.3 2.3-1.4-1.4 2.3-2.3a3.5 3.5 0 0 1 4.9 4.9Z',
  image: 'M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Zm0 2v9.6l3.3-3.3 3 3 4.2-4.2L19 14.6V6Zm4 1.5a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3Z',
  file: 'M6 2h8l6 6v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2Zm7 1.5V9h5.5ZM8 13h8v2H8zm0 4h8v2H8z',
  pin: 'M14 2l8 8-2 1-3-1-4 4 1 4-2 2-4-4-5 5-1-1 5-5-4-4 2-2 4 1 4-4-1-3z',
  trash: 'M9 3h6l1 2h4v2H4V5h4zm-3 6h12l-1 12H7z',
  open: 'M14 3h7v7h-2V6.4l-8.3 8.3-1.4-1.4L17.6 5H14zM5 5h6v2H5v12h12v-6h2v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Z',
  down: 'M11 4h2v9.2l3.3-3.3 1.4 1.4L12 17l-5.7-5.7 1.4-1.4 3.3 3.3zM5 19h14v2H5z',
  share: 'M18 16a3 3 0 0 0-2.4 1.2l-6.7-3.4a3 3 0 0 0 0-1.6l6.7-3.4A3 3 0 1 0 15 7l-6.7 3.4a3 3 0 1 0 0 3.2L15 17a3 3 0 1 0 3-1Z',
  send: 'M3 20V4l19 8zm2-3 11.9-5L5 7v3.5l6 1.5-6 1.5z',
  edit: 'M4 17.2V20h2.8l8.3-8.3-2.8-2.8zm14.7-7.6a1 1 0 0 0 0-1.4l-2.9-2.9a1 1 0 0 0-1.4 0l-1.6 1.6 4.3 4.3z',
  unlink: 'M17 7h-4v2h4a3 3 0 0 1 0 6h-4v2h4a5 5 0 0 0 0-10ZM11 15H7a3 3 0 0 1 0-6h4V7H7a5 5 0 0 0 0 10h4zM3.4 2 2 3.4 20.6 22l1.4-1.4z',
};
const icon = (n) => { const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); s.setAttribute('viewBox', '0 0 24 24'); const p = document.createElementNS('http://www.w3.org/2000/svg', 'path'); p.setAttribute('d', ICONS[n]); s.append(p); return s; };
let toastT;
function toast(msg, bad = false) {
  const t = $('#toast'); t.textContent = msg; t.className = 'toast' + (bad ? ' bad' : ''); t.hidden = false;
  clearTimeout(toastT); toastT = setTimeout(() => (t.hidden = true), bad ? Math.max(4500, msg.length * 60) : 1800);
}
function notice(msg, warn = false) { const n = $('#notice'); n.textContent = msg || ''; n.className = 'notice' + (warn ? ' warn' : ''); n.hidden = !msg; }
const fmtSize = (n) => (n < 1024 ? n + ' Б' : n < MB ? (n / 1024).toFixed(0) + ' КБ' : n < 1024 * MB ? (n / MB).toFixed(1) + ' МБ' : (n / MB / 1024).toFixed(2) + ' ГБ');
function fmtTime(sec) {
  const d = Date.now() / 1000 - sec;
  if (d < 45) return 'щойно';
  if (d < 3600) return Math.round(d / 60) + ' хв тому';
  if (d < 86400 && new Date(sec * 1000).getDate() === new Date().getDate()) return 'сьогодні ' + new Date(sec * 1000).toLocaleTimeString('uk-UA', { hour: '2-digit', minute: '2-digit' });
  return new Date(sec * 1000).toLocaleString('uk-UA', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
}
const isLink = (t) => /^(https?:\/\/|www\.)\S+$/i.test(t.trim()) && t.trim().length < 4096;
const MIME = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp', svg: 'image/svg+xml', pdf: 'application/pdf', txt: 'text/plain', zip: 'application/zip', mp4: 'video/mp4', mp3: 'audio/mpeg' };
const mimeOf = (name) => MIME[(name.split('.').pop() || '').toLowerCase()] || 'application/octet-stream';
const devName = (id) => (id === (S && S.deviceId) ? 'Цей пристрій' : devices.get(id)?.name || 'Від\'єднаний пристрій');

// ---------- views ----------
function show(view) { for (const v of ['setup', 'main', 'settings']) $('#' + v).hidden = v !== view; if (view === 'main') setTimeout(() => $('#q').focus(), 0); }
function applyTheme() {
  if (opt.theme) document.documentElement.dataset.theme = opt.theme; else delete document.documentElement.dataset.theme;
  const dark = opt.theme ? opt.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  document.querySelector('meta[name=theme-color]')?.setAttribute('content', dark ? '#15171b' : '#1f6feb');
}

// ---------- setup / login ----------
let authMode = 'login';
function setAuthMode(m) {
  authMode = m;
  $$('#setup .tab').forEach((t) => t.classList.toggle('active', t.dataset.mode === m));
  $$('#authForm [data-for]').forEach((el) => (el.hidden = !el.dataset.for.split(' ').includes(m)));
  $('#authBtn').textContent = { login: 'Увійти', pair: 'Підключити', register: 'Створити акаунт' }[m];
  $('#pass').autocomplete = m === 'register' ? 'new-password' : 'current-password';
  $('#authErr').textContent = '';
}
async function checkServer() {
  const srv = normServer($('#srv').value), st = $('#srvStatus');
  if (!srv) { st.textContent = 'Вкажіть адресу сервера'; st.className = 'error'; return null; }
  st.className = 'hint'; st.textContent = 'Перевірка…';
  try {
    const r = await fetch(srv + '/api/info').then((r) => r.json());
    if (r.app !== 'universal-clipboard') throw new Error();
    st.textContent = `✓ Сервер доступний · версія ${r.version} · реєстрація ${r.registration ? 'відкрита' : 'закрита'}`;
    return srv;
  } catch {
    st.className = 'error'; st.textContent = 'Сервер недоступний або це не Universal Clipboard'; return null;
  }
}
function defaultDeviceName() {
  if (native?.info?.hostname) return native.info.hostname;
  const ua = navigator.userAgent;
  const m = ua.match(/Android[^;]*;\s*([^;)]+?)(?:\sBuild|\))/);
  return m ? m[1].trim() : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows (браузер)' : /Linux/.test(ua) ? 'Linux (браузер)' : 'Браузер';
}
const platform = () => native?.info?.os || (isAndroid ? 'android' : 'web');
// Android bridge: hand a blob over to the app in base64 chunks; action = download | share | clipboard
async function androidFile(blob, name, action) {
  const tok = ANDROID.fileBegin(name, blob.type || 'application/octet-stream');
  for (let o = 0; o < blob.size; o += 512 * 1024) ANDROID.fileChunk(tok, b64.enc(new Uint8Array(await blob.slice(o, o + 512 * 1024).arrayBuffer())));
  const err = ANDROID.fileEnd(tok, action);
  if (err) throw new Error(err);
}
async function submitAuth(e) {
  e.preventDefault();
  const btn = $('#authBtn'), err = $('#authErr'); err.textContent = '';
  if (!crypto.subtle) { err.textContent = 'Шифрування доступне лише через HTTPS. Відкрийте застосунок за адресою https://…'; return; }
  const server = await checkServer(); if (!server) return;
  const device = { name: $('#devName').value.trim() || defaultDeviceName(), platform: platform() };
  const user = $('#user').value.trim(), pass = $('#pass').value;
  btn.disabled = true;
  try {
    let res, rawKey;
    if (authMode === 'pair') {
      const secret = codeDecode($('#pairCode').value);
      if (!secret) throw new Error('Код має 16 символів, наприклад 7K2M-…');
      const pk = await pairKeys(secret);
      res = await api('POST', '/api/pair/claim', { id: pk.id, device }, false, server);
      rawKey = await unseal(pk.key, b64.dec(res.wrappedKey), 'vault');
    } else {
      if (user.length < 2) throw new Error('Вкажіть ім\'я користувача');
      if (authMode === 'register') {
        if (pass.length < 8) throw new Error('Пароль має бути щонайменше 8 символів');
        if (pass !== $('#pass2').value) throw new Error('Паролі не збігаються');
      }
      btn.textContent = 'Обчислення ключа…';
      const keys = await deriveFromPassword(user, pass);
      if (authMode === 'register') {
        rawKey = rnd(32);
        const wrappedKey = b64.enc(await seal(keys.wrapKey, rawKey, 'vault'));
        res = await api('POST', '/api/register', { username: user, authKey: keys.authKey, wrappedKey, device }, false, server);
      } else {
        res = await api('POST', '/api/login', { username: user, authKey: keys.authKey, device }, false, server);
        rawKey = await unseal(keys.wrapKey, b64.dec(res.wrappedKey), 'vault');
      }
    }
    S = { server, token: res.token, deviceId: res.deviceId, key: b64.enc(rawKey), username: user };
    const info = await api('GET', '/api/me');
    S.username = info.username;
    store.set('session', S);
    $('#pass').value = $('#pass2').value = $('#pairCode').value = '';
    await start();
  } catch (ex) {
    S = null; err.textContent = ex.name === 'OperationError' ? 'Не вдалося розшифрувати ключ' : ex.message || String(ex);
  } finally { btn.disabled = false; $('#authBtn').textContent = { login: 'Увійти', pair: 'Підключити', register: 'Створити акаунт' }[authMode]; }
}
function toSetup(msg) {
  S && (S.token = null);
  store.del('session'); S = null; vault = null; items.clear(); seq = 0;
  pushAndroidSession();
  if (ws) { ws.onclose = null; ws.close(); ws = null; }
  $('#srv').value = store.get('lastServer', ANDROID ? ANDROID.server() : !native && location.protocol.startsWith('http') ? location.origin : '');
  $('#devName').value = defaultDeviceName();
  setAuthMode('login'); show('setup');
  if (msg) $('#authErr').textContent = msg;
  native?.call('set_tray', { state: { connected: false, paused: !opt.sync, server: '', recent: [] } }).catch(() => {});
}
function onRevoked() { toSetup('Цей пристрій від\'єднано від облікового запису. Увійдіть знову.'); }
async function logout(keepServer = true) {
  try { await api('POST', '/api/logout'); } catch {}
  if (keepServer) store.set('lastServer', S.server); else store.del('lastServer');
  toSetup();
}

// ---------- sync ----------
let syncChain = Promise.resolve();
const queue = (fn) => (syncChain = syncChain.then(fn).catch((e) => console.warn('sync', e.message)));
async function decryptMeta(it) {
  try { it.m = JSON.parse(dec.decode(await unseal(vault.aes, b64.dec(it.meta), 'meta'))); }
  catch { it.m = { kind: 'text', text: '⚠ Не вдалося розшифрувати (інший ключ?)', broken: true }; }
  return it;
}
async function fullSync() {
  const r = await api('GET', '/api/items?since=0');
  const fresh = new Map();
  for (const it of r.items) fresh.set(it.id, await decryptMeta(it));
  items.clear(); for (const [k, v] of fresh) items.set(k, v);
  seq = r.seq; render();
}
async function incSync() {
  const r = await api('GET', '/api/items?since=' + seq);
  for (const it of r.items) {
    if (it.deleted) { items.delete(it.id); continue; }
    const prev = items.get(it.id);
    items.set(it.id, await decryptMeta(it));
    const changed = !prev || prev.updated !== it.updated;
    if (changed && opt.autoClip && opt.sync && it.device !== S.deviceId && it.m.kind !== 'file' && !it.m.broken) copyItem(it, { silent: true });
  }
  seq = r.seq; render();
}
async function loadDevices() {
  const r = await api('GET', '/api/devices');
  devices = new Map(r.devices.map((d) => [d.id, d]));
  if (!$('#settings').hidden) renderDevices();
}
function connect() {
  if (!S || ws) return;
  setConn('connecting');
  ws = new WebSocket(S.server.replace(/^http/, 'ws') + '/api/ws?token=' + encodeURIComponent(S.token));
  ws.onopen = () => {
    wsBackoff = 1000; setConn('ok');
    queue(fullSync); loadDevices().catch(() => {});
    flushOutbox();
  };
  ws.onmessage = (e) => { try { const m = JSON.parse(e.data); if (m.seq > seq) { queue(incSync); loadDevices().catch(() => {}); } } catch {} };
  ws.onclose = (ev) => {
    ws = null;
    if (ev.code === 4001) return onRevoked();
    if (!S) return;
    setConn('bad');
    // a 401 on the handshake looks like a plain close; check the token before retrying forever
    api('GET', '/api/me').catch(() => {});
    setTimeout(connect, wsBackoff); wsBackoff = Math.min(wsBackoff * 2, 30000);
  };
}
function setConn(s) { connState = s; renderStatus(); pushTray(); }
function renderStatus() {
  const dot = $('#dot'), txt = $('#statusText');
  const paused = !opt.sync;
  dot.className = 'dot ' + (connState === 'bad' ? 'bad' : paused ? 'warn' : connState === 'ok' ? 'ok' : '');
  txt.textContent = connState === 'bad' ? 'Немає з\'єднання — повторюю…' : connState === 'connecting' ? 'Підключення…' : paused ? 'Синхронізацію призупинено' : 'Синхронізовано';
  $('#srvHost').textContent = S ? host(S.server) : '';
  $('#srvHost').title = S ? `${S.username} @ ${S.server}` : '';
}

// ---------- adding content ----------
// A source is {size, chunks, read(i) → Promise<Uint8Array>}.
const memSource = (u8) => ({ size: u8.length, chunks: Math.ceil(u8.length / CHUNK), read: async (i) => u8.subarray(i * CHUNK, (i + 1) * CHUNK) });
const nativeFileSource = (f) => ({ size: f.size, chunks: Math.ceil(f.size / CHUNK), read: async (i) => new Uint8Array(await native.call('read_file', { path: f.path, offset: i * CHUNK, len: CHUNK })) });
const webFileSource = (file) => ({ size: file.size, chunks: Math.ceil(file.size / CHUNK), read: async (i) => new Uint8Array(await file.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer()) });

async function createItem(hash, meta, src) {
  const sealed = b64.enc(await seal(vault.aes, JSON.stringify(meta), 'meta'));
  const r = await api('POST', '/api/items', { hash, meta: sealed, chunks: src ? src.chunks : 0, size: src ? src.size : 0 });
  const it = await decryptMeta(r.item);
  if (!src || r.duplicate) { items.set(it.id, it); render(); return it; }
  uploads.set(it.id, 0); items.set(it.id, it); render();
  try {
    for (let i = 0; i < src.chunks; i++) {
      const c = await seal(vault.aes, await src.read(i), `${meta.bid}:${i}:${src.chunks}`);
      for (let attempt = 0; ; attempt++) {
        try { await api('PUT', `/api/items/${it.id}/chunks/${i}`, c, true); break; }
        catch (e) { if (attempt >= 3 || e.status) throw e; await new Promise((r) => setTimeout(r, 1500 * (attempt + 1))); }
      }
      uploads.set(it.id, (i + 1) / src.chunks); renderProgress(it.id);
    }
  } catch (e) { items.delete(it.id); throw e; } finally { uploads.delete(it.id); render(); }
  return it;
}
// offline-tolerant wrapper: network failures go to the outbox and are retried on reconnect
// returns the created item, or null when it failed (the error is shown and reported)
async function send(task, label) {
  try { return (await task()) || null; }
  catch (e) {
    report(`send ${label}: ${e.status || ''} ${e.message}`);
    if (!e.status && e.message !== 'Пристрій від\'єднано') {
      outbox.push(() => send(task, label)); toast(`Немає з'єднання — «${label}» надішлю пізніше`, true);
      setTimeout(flushOutbox, 5000);
    } else toast(e.message, true);
    return null;
  }
}
function flushOutbox() { for (const t of outbox.splice(0)) t(); }
// Short error reports into the server log (never any clipboard content) so failures on phones can be traced.
function report(msg) {
  if (!S || !S.token) return;
  fetch(S.server + '/api/log', { method: 'POST', headers: { Authorization: 'Bearer ' + S.token, 'Content-Type': 'application/json' },
    body: JSON.stringify({ msg: String(msg).slice(0, 300), ua: navigator.userAgent.slice(0, 120) }) }).catch(() => {});
}
window.addEventListener('error', (e) => report('js: ' + e.message + ' @' + (e.filename || '').split('/').pop() + ':' + e.lineno));
window.addEventListener('unhandledrejection', (e) => report('promise: ' + (e.reason && e.reason.message || e.reason)));
async function addText(text, how = 'manual') {
  if (!text || !text.trim()) return;
  if (enc.encode(text).length > TEXT_MAX) return toast('Текст більший за 1 МБ — збережіть його як файл', true);
  const hash = await textHash(text);
  if (how === 'auto' && hash === lastWritten) return; // we just put this into the clipboard ourselves
  const meta = { kind: isLink(text) ? 'link' : 'text', text };
  return send(() => createItem(hash, meta), meta.kind === 'link' ? 'посилання' : 'текст');
}
async function makeThumb(blob) {
  try {
    const bmp = await createImageBitmap(blob);
    const k = Math.min(1, 320 / Math.max(bmp.width, bmp.height));
    const c = document.createElement('canvas'); c.width = Math.max(1, Math.round(bmp.width * k)); c.height = Math.max(1, Math.round(bmp.height * k));
    c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);
    return { thumb: c.toDataURL('image/jpeg', 0.72), w: bmp.width, h: bmp.height };
  } catch { return {}; }
}
async function addBlob(kind, name, mime, src, how = 'manual', blobForThumb = null) {
  if (me && me.maxItemBytes && src.size > me.maxItemBytes) return toast(`«${name || 'Зображення'}» більший за ліміт сервера ${fmtSize(me.maxItemBytes)}`, true);
  const hash = await blobHash(kind, name, src);
  if (how === 'auto' && hash === lastWritten) return;
  const meta = { kind, name, mime, size: src.size, bid: hex(rnd(8)) };
  if (mime.startsWith('image/') && src.size < 30 * MB) {
    Object.assign(meta, await makeThumb(blobForThumb || new Blob([src.size <= CHUNK ? await src.read(0) : await readAll(src)], { type: mime })));
  }
  return send(() => createItem(hash, meta, src), name || 'зображення');
}
async function readAll(src) { const out = new Uint8Array(src.size); for (let i = 0; i < src.chunks; i++) out.set(await src.read(i), i * CHUNK); return out; }
async function addWebFile(file) {
  const kind = file.type.startsWith('image/') ? 'image' : 'file';
  return addBlob(kind, file.name, file.type || mimeOf(file.name), webFileSource(file), 'manual', kind === 'image' ? file : null);
}
const excluded = (src) => src && opt.exclude.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean).includes(src.toLowerCase());
// clipboard change captured by the desktop app; `forced` = it came from Ctrl+Alt+C, which always sends
async function onCapture(c) {
  if (!S || !vault) return;
  const forced = !!c.forced;
  if (!forced && (!opt.sync || !opt.autoSend || excluded(c.source))) return;
  const how = forced ? 'manual' : 'auto';
  if (c.kind === 'text') return addText(c.text, how);
  if (c.kind === 'image') {
    if (!opt.images && !forced) return;
    const u8 = new Uint8Array(await native.call('take_blob', { id: c.blob }));
    return addBlob('image', '', 'image/png', memSource(u8), how);
  }
  if (c.kind === 'files' && (opt.files || forced)) {
    for (const f of c.files) {
      if (f.dir) { toast(`Теки не синхронізуються: ${f.name}`, true); continue; }
      if (!forced && f.size > opt.fileMB * MB) { if (!pendingLarge.some((p) => p.path === f.path)) pendingLarge.unshift(f); render(); continue; }
      await addBlob('file', f.name, mimeOf(f.name), nativeFileSource(f), how);
    }
  }
}

// ---------- using items ----------
async function fetchBlob(it, onChunk) {
  const out = [];
  for (let i = 0; i < it.chunks; i++) {
    const c = await api('GET', `/api/items/${it.id}/chunks/${i}`);
    const p = await unseal(vault.aes, c, `${it.m.bid}:${i}:${it.chunks}`);
    if (onChunk) await onChunk(p, i); else out.push(p);
  }
  return onChunk ? null : new Blob(out, { type: it.m.mime || 'application/octet-stream' });
}
async function toPng(blob) {
  if (blob.type === 'image/png') return blob;
  const bmp = await createImageBitmap(blob);
  const c = document.createElement('canvas'); c.width = bmp.width; c.height = bmp.height;
  c.getContext('2d').drawImage(bmp, 0, 0);
  return new Promise((r) => c.toBlob(r, 'image/png'));
}
// desktop: stream the decrypted file into the app's cache and return its path
async function saveReceived(it) {
  const have = await native.call('received_path', { id: it.id, name: it.m.name, size: it.m.size });
  if (have) return have;
  let path = null;
  await fetchBlob(it, async (p, i) => {
    path = await native.call('save_chunk', p, { headers: { 'x-id': it.id, 'x-name': encodeURIComponent(it.m.name), 'x-append': i ? '1' : '0' } });
  });
  return path;
}
// returns true when the item is in the local clipboard
async function copyItem(it, { silent = false } = {}) {
  const m = it.m;
  try {
    if (m.kind === 'text' || m.kind === 'link') {
      if (native) await native.call('write_text', { text: m.text });
      else if (ANDROID) ANDROID.copyText(m.text);
      else await navigator.clipboard.writeText(m.text);
    } else if (m.kind === 'image') {
      if (native) await native.call('write_image', new Uint8Array(await (await toPng(await fetchBlob(it))).arrayBuffer()));
      else if (ANDROID) await androidFile(await fetchBlob(it), it.m.name || 'image.png', 'clipboard');
      // the browser needs the ClipboardItem synchronously within the click; the data may arrive later
      else await navigator.clipboard.write([new ClipboardItem({ 'image/png': fetchBlob(it).then(toPng) })]);
    } else if (m.kind === 'file') {
      if (!native) return downloadItem(it);
      if (!silent) toast('Завантаження файлу…');
      await native.call('write_files', { paths: [await saveReceived(it)] });
    }
    lastWritten = it.hash;
    if (!silent) {
      toast(native ? 'Скопійовано — вставляйте через Ctrl+V' : 'Скопійовано');
      if (native) setTimeout(() => native.call('hide_popup').catch(() => {}), 250);
    }
    return true;
  } catch (e) { if (!silent) toast('Не вдалося скопіювати: ' + (e.message || e), true); return false; }
}
// Ctrl+Alt+V: the newest item from any device goes into the clipboard and Ctrl+V is pressed for you
async function pasteLatest() {
  if (!S || !vault) return native.call('hide_popup').catch(() => {});
  const it = [...items.values()].filter((x) => !x.m.broken).sort((a, b) => b.updated - a.updated || b.seq - a.seq)[0];
  if (!it || !(await copyItem(it, { silent: true }))) return;
  // no way to inject keys here (e.g. GNOME without the extension): the item is in the clipboard anyway
  native.call('simulate_paste').catch(() => {});
}
const HK_ACTION = { paste: 'Вставити останнє', copy: 'Скопіювати в спільний', open: 'Відкрити буфер' };
async function downloadItem(it) {
  try {
    if (ANDROID) {
      toast('Завантаження…');
      await androidFile(await fetchBlob(it), it.m.name || (it.m.kind === 'image' ? 'image.png' : 'file'), 'download');
      return toast('Збережено в «Завантаження»');
    }
    if (native) {
      const dest = await native.call('save_to_downloads', { path: await saveReceived(it) });
      toast('Збережено: ' + dest);
      TAURI.opener?.revealItemInDir(dest).catch(() => {});
      return;
    }
    toast('Завантаження…');
    const blob = await fetchBlob(it);
    const a = h('a', { href: URL.createObjectURL(blob), download: it.m.name || (it.m.kind === 'image' ? 'image.png' : 'file') });
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  } catch (e) { toast('Не вдалося завантажити: ' + e.message, true); }
}
async function shareItem(it) {
  try {
    const m = it.m;
    if (ANDROID) return (m.kind === 'text' || m.kind === 'link') ? ANDROID.shareText(m.text) : await androidFile(await fetchBlob(it), m.name || 'image.png', 'share');
    if (m.kind === 'text' || m.kind === 'link') return await navigator.share(m.kind === 'link' ? { url: m.text } : { text: m.text });
    const blob = await fetchBlob(it);
    await navigator.share({ files: [new File([blob], m.name || 'image.png', { type: blob.type })] });
  } catch (e) { if (e.name !== 'AbortError') toast('Не вдалося поділитися: ' + e.message, true); }
}
function openLink(url) {
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  if (native) TAURI.opener.openUrl(url).catch((e) => toast(String(e), true));
  else if (ANDROID) ANDROID.openUrl(url);
  else window.open(url, '_blank', 'noopener');
}
async function togglePin(it) { await api('PATCH', '/api/items/' + it.id, { pinned: !it.pinned }).catch((e) => toast(e.message, true)); it.pinned = !it.pinned; render(); }
async function removeItem(it) { await api('DELETE', '/api/items/' + it.id).catch((e) => toast(e.message, true)); items.delete(it.id); render(); }

// ---------- rendering ----------
function matches(it, q) {
  const m = it.m;
  if (filter === 'pinned' ? !it.pinned : filter !== 'all' && m.kind !== filter) return false;
  return !q || (m.text || '').toLowerCase().includes(q) || (m.name || '').toLowerCase().includes(q);
}
function render() {
  if (!S) return;
  const q = $('#q').value.trim().toLowerCase();
  // pinned items first (easier to find), then newest
  visible = [...items.values()].filter((it) => matches(it, q)).sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || b.updated - a.updated || b.seq - a.seq);
  selIdx = Math.max(0, Math.min(selIdx, visible.length - 1));
  const list = $('#list');
  list.replaceChildren(
    ...pendingLarge.map(renderPending),
    ...visible.map((it, i) => renderItem(it, i)),
  );
  const empty = $('#empty');
  empty.hidden = visible.length + pendingLarge.length > 0;
  empty.textContent = items.size === 0
    ? (native ? 'Скопіюйте щось на будь-якому пристрої — воно з\'явиться тут.' : 'Поки порожньо. Скопіюйте щось на комп\'ютері або надішліть кнопкою вище.')
    : 'Нічого не знайдено';
  pushTray();
}
function renderPending(f) {
  return h('li', { class: 'item' },
    h('div', { class: 'ic' }, icon('file')),
    h('div', { class: 'body' }, h('div', { class: 'pv' }, f.name), h('div', { class: 'meta' }, `${fmtSize(f.size)} · завеликий для автонадсилання`)),
    h('div', { class: 'acts', style: 'opacity:1' },
      h('button', { class: 'btn primary', onclick: async (e) => { e.stopPropagation(); pendingLarge.splice(pendingLarge.indexOf(f), 1); render(); await addBlob('file', f.name, mimeOf(f.name), nativeFileSource(f)); } }, 'Надіслати'),
      h('button', { class: 'icon-btn', title: 'Не надсилати', onclick: (e) => { e.stopPropagation(); pendingLarge.splice(pendingLarge.indexOf(f), 1); render(); } }, icon('trash'))));
}
function renderItem(it, i) {
  const m = it.m;
  const ic = h('div', { class: 'ic' }, m.thumb ? h('img', { src: m.thumb, alt: '', loading: 'lazy' }) : icon(m.kind in ICONS ? m.kind : 'text'));
  let pv;
  if (m.kind === 'image') pv = m.name || (m.w ? `Зображення ${m.w}×${m.h}` : 'Зображення');
  else if (m.kind === 'file') pv = m.name;
  else pv = m.text.length > 400 ? m.text.slice(0, 400) + '…' : m.text;
  const mono = m.kind === 'text' && /[{};=<>]|^\s{2,}/m.test(m.text);
  const metaLine = [devName(it.device), fmtTime(it.updated), it.size ? fmtSize(it.size) : m.kind === 'text' && m.text.length > 400 ? m.text.length + ' симв.' : null].filter(Boolean).join(' · ');
  const act = (name, title, fn) => h('button', { class: 'icon-btn', title, 'aria-label': title, onclick: (e) => { e.stopPropagation(); fn(); } }, icon(name));
  const acts = h('div', { class: 'acts' },
    m.kind === 'link' && act('open', 'Відкрити', () => openLink(m.text)),
    (m.kind === 'file' || m.kind === 'image') && act('down', native ? 'Зберегти в Завантаження' : 'Завантажити', () => downloadItem(it)),
    !native && navigator.share && act('share', 'Поділитися', () => shareItem(it)),
    act('pin', it.pinned ? 'Відкріпити' : 'Закріпити', () => togglePin(it)),
    act('trash', 'Видалити', () => removeItem(it)));
  const li = h('li', {
    class: 'item' + (i === selIdx ? ' sel' : ''), role: 'option', 'aria-selected': i === selIdx ? 'true' : 'false', 'data-id': it.id,
    title: m.kind === 'link' ? m.text : null,
    onclick: () => { selIdx = i; copyItem(it); },
  }, ic, h('div', { class: 'body' }, h('div', { class: 'pv' + (mono ? ' mono' : '') + (m.kind === 'link' ? ' link' : '') }, pv), h('div', { class: 'meta' }, metaLine)), acts);
  if (it.pinned) li.append(h('span', { class: 'pin', title: 'Закріплено' }, icon('pin')));
  if (uploads.has(it.id)) li.append(h('div', { class: 'bar' }, h('i', { style: `width:${Math.round(uploads.get(it.id) * 100)}%` })));
  return li;
}
function renderProgress(id) { const bar = document.querySelector(`[data-id="${id}"] .bar i`); if (bar) bar.style.width = Math.round(uploads.get(id) * 100) + '%'; }
function moveSel(d) {
  if (!visible.length) return;
  selIdx = (selIdx + d + visible.length) % visible.length;
  $$('#list .item[data-id]').forEach((el, i) => { el.classList.toggle('sel', i === selIdx); el.setAttribute('aria-selected', i === selIdx); });
  document.querySelector('#list .item.sel')?.scrollIntoView({ block: 'nearest' });
}
let trayT;
function pushTray() {
  if (!native) return;
  clearTimeout(trayT);
  trayT = setTimeout(() => {
    // the tray menu stays "recent": newest first, pinned or not
    const recent = [...visible].sort((a, b) => b.updated - a.updated || b.seq - a.seq).slice(0, 5).map((it) => ({ id: it.id, label: (it.m.kind === 'image' ? '🖼 ' : it.m.kind === 'file' ? '📄 ' : '') + (it.m.name || it.m.text || 'Зображення').replace(/\s+/g, ' ').slice(0, 48) }));
    native.call('set_tray', { state: { connected: connState === 'ok', paused: !opt.sync, server: S ? host(S.server) : '', recent } }).catch(() => {});
  }, 150);
}

// ---------- settings ----------
async function openSettings(tab = 'general') {
  show('settings'); setTab(tab);
  $('#sServer').textContent = S.server; $('#sUser').textContent = S.username;
  $('#sState').textContent = $('#statusText').textContent;
  for (const [id, k] of [['oSync', 'sync'], ['oReadOnOpen', 'readOnOpen'], ['oAutoClip', 'autoClip'], ['oImages', 'images'], ['oFiles', 'files'], ['oAutostart', 'autostart'], ['oAutoUpdate', 'autoUpdate'], ['oBgSend', 'bgSend'], ['oAClip', 'autoClip'], ['oNotify', 'notify'], ['oAUpdate', 'autoUpdate']]) $('#' + id).checked = !!opt[k];
  $('#oSendMode').value = opt.autoSend ? 'auto' : 'manual';
  $('#oFileMB').value = opt.fileMB; $('#oExclude').value = opt.exclude; $('#oTheme').value = opt.theme;
  $('#aboutLine').textContent = 'Universal Clipboard · вміст шифрується на ваших пристроях, сервер бачить лише зашифровані дані';
  try {
    me = await api('GET', '/api/me');
    $('#adminTab').hidden = !me.isAdmin;
    $('#sUsage').textContent = `${fmtSize(me.usedBytes)} з ${me.quotaBytes ? fmtSize(me.quotaBytes) : '∞'} · ${me.maxItemBytes ? 'до ' + fmtSize(me.maxItemBytes) + ' на елемент' : 'без ліміту на розмір'}`;
    const st = await api('GET', '/api/settings');
    $('#hDays').value = st.settings.retentionDays; $('#hMax').value = st.settings.maxItems; $('#hDup').value = st.settings.dupMode;
    $('#hLimits').textContent = `Ваші ліміти (задає адміністратор сервера): ${st.limits.retentionDays || '∞'} днів, ${st.limits.maxItems || '∞'} елементів. Закріплені елементи не видаляються автоматично.`;
  } catch {}
  if (ANDROID) renderAndroidSettings();
  if (native) { renderNativeSettings(); $('#sVersion').textContent = native.info.version || '—'; }
  loadDevices().then(renderDevices).catch(() => {});
}
function setTab(tab) {
  $$('#setTabs .tab').forEach((t) => t.classList.toggle('active', t.dataset.tab === tab));
  $$('#settings .pane').forEach((p) => (p.hidden = p.dataset.pane !== tab));
  if (tab === 'admin') renderAdmin();
}

function renderAndroidSettings() {
  try {
    const st = JSON.parse(ANDROID.bgStatus());
    const yes = (v) => (v ? '✓ є' : '✗ немає');
    $('#aOverlay').textContent = yes(st.overlay); $('#aLogs').textContent = yes(st.readLogs); $('#aBattery').textContent = yes(st.battery);
    $('#aWatch').textContent = { off: 'вимкнено', 'no-permission': '✗ немає дозволів', waiting: 'чекає на перше копіювання', working: '✓ працює' + (st.lastTrigger ? ', останнє ' + new Date(st.lastTrigger).toLocaleTimeString() : ''), stopped: '✗ зупинилося (відкрийте застосунок)' }[st.watch] || st.watch;
    $('#aOverlayBtn').hidden = st.overlay; $('#aBatteryBtn').hidden = st.battery;
    $('#aAdb').textContent = `adb shell pm grant ${st.package} android.permission.READ_LOGS`;
  } catch (e) { report('bgStatus: ' + e.message); }
}

// The vault key stays the same; only its password wrapping changes, so history and devices keep working.
async function changePassword() {
  const msg = $('#pwMsg'), btn = $('#pwBtn'), old = $('#pwOld').value, nw = $('#pwNew').value;
  if (nw.length < 8) return (msg.textContent = 'Новий пароль має бути щонайменше 8 символів');
  if (nw !== $('#pwNew2').value) return (msg.textContent = 'Паролі не збігаються');
  btn.disabled = true; msg.textContent = 'Обчислення ключа…';
  try {
    const [o, n] = await Promise.all([deriveFromPassword(S.username, old), deriveFromPassword(S.username, nw)]);
    const wrappedKey = b64.enc(await seal(n.wrapKey, b64.dec(S.key), 'vault'));
    await api('PUT', '/api/password', { oldAuthKey: o.authKey, authKey: n.authKey, wrappedKey, signOutOthers: $('#pwOut').checked });
    $('#pwOld').value = $('#pwNew').value = $('#pwNew2').value = '';
    msg.textContent = $('#pwOut').checked ? 'Пароль змінено, інші пристрої від\'єднано' : 'Пароль змінено';
  } catch (e) { msg.textContent = e.status === 403 ? 'Поточний пароль неправильний' : e.message; }
  finally { btn.disabled = false; }
}

// ---------- admin (first account): registration, number of users, everyone's limits ----------
const LIMIT_FIELDS = [['itemMB', 'Один файл, МБ'], ['quotaMB', 'Сховище, МБ'], ['items', 'Елементів'], ['days', 'Зберігати днів']];
function fillAdminServer(srv) {
  $('#aReg').value = srv.registration === 'open' ? 'open' : 'closed';
  $('#aMaxUsers').value = srv.maxUsers;
  $('#aDefItem').value = srv.defaults.itemMB; $('#aDefQuota').value = srv.defaults.quotaMB;
  $('#aDefItems').value = srv.defaults.items; $('#aDefDays').value = srv.defaults.days;
}
async function renderAdmin(data) {
  try { data ||= await api('GET', '/api/admin'); } catch (e) { toast(e.message, true); return; }
  fillAdminServer(data.server);
  const num = (v) => (v === '' ? null : Math.max(0, Math.floor(+v) || 0));
  $('#aUsers').replaceChildren(...data.users.map((u) => {
    const inputs = {};
    const fields = LIMIT_FIELDS.map(([k, label]) => h('label', {}, h('span', {}, label),
      (inputs[k] = h('input', { type: 'number', min: '0', value: u.overrides[k] ?? '', placeholder: String(data.server.defaults[k]) }))));
    const used = `${fmtSize(u.usedBytes)}${u.limits.quotaMB ? ' з ' + fmtSize(u.limits.quotaMB * MB) : ''} · ${u.items} елем. · пристроїв: ${u.devices}`;
    return h('li', {},
      h('div', { class: 'head' }, h('b', {}, u.username), u.admin ? h('span', { class: 'badge' }, 'адмін') : null, u.me ? h('span', { class: 'muted' }, '· ви') : null),
      h('div', { class: 'meta' }, used),
      h('div', { class: 'limits' }, fields),
      h('div', { class: 'row gap' },
        h('button', { class: 'btn', onclick: async () => {
          const body = Object.fromEntries(LIMIT_FIELDS.map(([k]) => [k, num(inputs[k].value.trim())]));
          try { await renderAdmin(await api('PUT', '/api/admin/users/' + u.id, body)); toast('Ліміти збережено'); if (u.me) me = await api('GET', '/api/me'); }
          catch (e) { toast(e.message, true); }
        } }, 'Зберегти'),
        u.me ? null : h('button', { class: 'btn danger', onclick: async () => {
          if (!confirm(`Видалити користувача «${u.username}» разом з усією його історією? Це не можна скасувати.`)) return;
          try { await renderAdmin(await api('DELETE', '/api/admin/users/' + u.id)); toast('Користувача видалено'); } catch (e) { toast(e.message, true); }
        } }, 'Видалити')));
  }));
}
async function saveAdminServer() {
  const n = (id) => Math.max(0, Math.floor(+$('#' + id).value) || 0);
  try {
    const data = await api('PUT', '/api/admin/server', { registration: $('#aReg').value, maxUsers: n('aMaxUsers'),
      defaults: { itemMB: n('aDefItem'), quotaMB: n('aDefQuota'), items: n('aDefItems'), days: n('aDefDays') } });
    await renderAdmin(data); me = await api('GET', '/api/me'); toast('Налаштування сервера збережено');
  } catch (e) { toast(e.message, true); }
}
const PLAT = { windows: 'Windows', linux: 'Debian / Linux', android: 'Android', web: 'Браузер' };
function renderDevices() {
  $('#devList').replaceChildren(...[...devices.values()].map((d) => h('li', { class: 'dev' },
    h('span', { class: 'dot ' + (d.online ? 'ok' : '') }),
    h('div', { class: 'body' },
      h('div', { class: 'name' }, d.name, d.current ? h('span', { class: 'muted' }, ' · цей пристрій') : null),
      h('div', { class: 'meta' }, `${PLAT[d.platform] || d.platform || '—'} · ${d.online ? 'онлайн' : 'остання синхронізація ' + fmtTime(d.lastSeen)}`)),
    h('button', { class: 'icon-btn', title: 'Перейменувати', 'aria-label': 'Перейменувати', onclick: async () => {
      const name = prompt('Нова назва пристрою', d.name);
      if (name && name.trim()) { await api('PATCH', '/api/devices/' + d.id, { name: name.trim() }).catch((e) => toast(e.message, true)); loadDevices(); }
    } }, icon('edit')),
    d.current ? null : h('button', { class: 'icon-btn danger', title: 'Від\'єднати', 'aria-label': 'Від\'єднати', onclick: async () => {
      if (!confirm(`Від'єднати «${d.name}»? Він втратить доступ до буфера.`)) return;
      await api('DELETE', '/api/devices/' + d.id).catch((e) => toast(e.message, true)); loadDevices();
    } }, icon('unlink')))));
}
async function createPairCode() {
  const secret = rnd(10), pk = await pairKeys(secret);
  const wrapped = b64.enc(await seal(pk.key, b64.dec(S.key), 'vault'));
  try {
    await api('POST', '/api/pair', { id: pk.id, wrapped });
    $('#pairOut').hidden = false; $('#pairCodeOut').textContent = codeEncode(secret);
  } catch (e) { toast(e.message, true); }
}
async function renderNativeSettings() {
  const info = native.info || {};
  const SESS = { windows: 'Windows', x11: 'X11', wayland: 'Wayland', 'gnome-wayland': 'GNOME на Wayland' };
  const WATCH = { win32: 'системний (Windows)', xfixes: 'XFixes (X11)', 'data-control': 'Wayland data-control', 'gnome-extension': 'розширення GNOME', none: 'недоступне' };
  const st = await native.call('session_info').catch(() => info);
  $('#sSession').textContent = SESS[st.session] || st.session;
  $('#sWatcher').textContent = WATCH[st.watcher] || st.watcher;
  $('#watchInfo').textContent = st.watcher === 'none'
    ? 'Це середовище не дає застосункам стежити за буфером. На GNOME (Wayland) встановіть розширення «Universal Clipboard» (папка gnome-extension) і перезайдіть у сесію.' : '';
  const box = $('#hotkeys');
  box.replaceChildren(...opt.hotkeys.map((hk, i) => h('div', { class: 'hk' },
    h('input', { type: 'checkbox', checked: hk.on, 'aria-label': 'Увімкнено', onchange: (e) => { hk.on = e.target.checked; saveOpt(); applyHotkeys(); } }),
    h('span', { class: 'act' }, HK_ACTION[hk.action] || hk.action),
    h('input', { type: 'text', value: hk.keys, spellcheck: 'false', onchange: (e) => { hk.keys = e.target.value.trim(); saveOpt(); applyHotkeys(); } }),
    h('span', { class: 'st', id: 'hkst' + i }))));
  applyHotkeys();
}
async function applyHotkeys() {
  if (!native) return;
  try {
    const r = await native.call('set_hotkeys', { hotkeys: opt.hotkeys.filter((k) => k.on && k.keys).map(({ keys, action }) => ({ keys, action })) });
    opt.hotkeys.forEach((hk, i) => {
      const el = document.getElementById('hkst' + i); if (!el) return;
      const res = r.results.find((x) => x.keys === hk.keys);
      el.textContent = !hk.on ? 'вимкнено' : res?.ok ? 'активна' : 'зайнята';
      el.className = 'st ' + (!hk.on ? '' : res?.ok ? 'ok' : 'bad');
      el.title = res?.error || '';
    });
    $('#hkInfo').textContent = r.mode === 'portal'
      ? 'Wayland: комбінацію зареєстровано через системний portal. Якщо середовище показало діалог — підтвердьте його; змінити клавішу можна і в налаштуваннях системи.'
      : r.mode === 'command'
        ? 'Це середовище не дозволяє застосункам реєструвати глобальні клавіші. Додайте власні комбінації в налаштуваннях системи з командами: ucb-desktop --paste (вставити останнє), ucb-desktop --copy (скопіювати в спільний) і ucb-desktop --open (відкрити буфер).'
        : 'Формат: Ctrl, Alt, Shift, Super (Win) + клавіша, наприклад Ctrl+Alt+V. «Вставити останнє» кладе найновіший елемент у буфер і одразу вставляє його; «Скопіювати в спільний» копіює виділене і надсилає його в будь-якому режимі.';
  } catch (e) { $('#hkInfo').textContent = String(e); }
}
function bindSettings() {
  const bool = (id, k, after) => $('#' + id).addEventListener('change', (e) => { opt[k] = e.target.checked; saveOpt(); after && after(); });
  bool('oSync', 'sync', () => { renderStatus(); pushTray(); });
 $('#oSendMode').addEventListener('change', (e) => { opt.autoSend = e.target.value === 'auto'; saveOpt(); });
  bool('oReadOnOpen', 'readOnOpen'); bool('oAutoClip', 'autoClip'); bool('oImages', 'images'); bool('oFiles', 'files');
  bool('oAutostart', 'autostart', () => syncAutostart());
  bool('oBgSend', 'bgSend'); bool('oNotify', 'notify'); bool('oAUpdate', 'autoUpdate');
  bool('oAClip', 'autoClip', () => ($('#oAutoClip').checked = opt.autoClip));
  $('#oAutoClip').addEventListener('change', () => ($('#oAClip').checked = opt.autoClip));
  if (ANDROID) {
    $('#aOverlayBtn').onclick = () => ANDROID.openSetting('overlay');
    $('#aUpdBtn').onclick = () => ANDROID.checkUpdate();
    $('#aVersion').textContent = 'Версія ' + ANDROID.version();
    $('#aBatteryBtn').onclick = () => ANDROID.openSetting('battery');
    window.addEventListener('focus', () => { if (!$('#settings').hidden) renderAndroidSettings(); });
  }
  bool('oAutoUpdate', 'autoUpdate');
  $('#updBtn').onclick = () => checkUpdate('manual');
  $('#oFileMB').addEventListener('change', (e) => { opt.fileMB = Math.max(0, +e.target.value || 0); saveOpt(); });
  $('#oExclude').addEventListener('change', (e) => { opt.exclude = e.target.value; saveOpt(); });
  $('#oTheme').addEventListener('change', (e) => { opt.theme = e.target.value; store.set('themeChosen', true); saveOpt(); applyTheme(); });
  $('#changeSrv').onclick = () => { if (confirm('Змінити сервер? Цей пристрій вийде з поточного облікового запису, історія іншого сервера не змішається з цією.')) logout(false).then(() => ANDROID && ANDROID.changeServer()); };
  $('#pwBtn').onclick = changePassword;
  $('#logout').onclick = () => { if (confirm('Вийти з облікового запису на цьому пристрої?')) logout(true); };
  $('#pairBtn').onclick = createPairCode;
  $('#aSave').onclick = saveAdminServer;
  $('#hSave').onclick = async () => {
    try {
      const r = await api('PUT', '/api/settings', { retentionDays: +$('#hDays').value || 0, maxItems: +$('#hMax').value || 0, dupMode: $('#hDup').value });
      $('#hDays').value = r.settings.retentionDays; $('#hMax').value = r.settings.maxItems; toast('Збережено');
    } catch (e) { toast(e.message, true); }
  };
  $('#hClear').onclick = async () => { if (confirm('Очистити історію на всіх пристроях? Закріплені елементи залишаться.')) { await api('DELETE', '/api/items').catch((e) => toast(e.message, true)); queue(fullSync); } };
  $$('#setTabs .tab').forEach((t) => (t.onclick = () => setTab(t.dataset.tab)));
  $('#backBtn').onclick = () => show('main');
}

// ---------- web/Android: clipboard reading, share target ----------
async function pasteFromClipboard(how = 'manual') {
  if (ANDROID) {
    const t = ANDROID.readClipboard();
    if (t) return addText(t, how);
    if (how === 'manual') toast('Буфер телефону порожній або там не текст (фото надсилайте через «Поділитися»)');
    return;
  }
  try {
    if (navigator.clipboard.read && opt.images) {
      for (const ci of await navigator.clipboard.read()) {
        const type = ci.types.find((t) => t.startsWith('image/'));
        if (type) { const b = await ci.getType(type); return addBlob('image', '', type, webFileSource(b), how, b); }
        if (ci.types.includes('text/plain')) return addText(await (await ci.getType('text/plain')).text(), how);
      }
    }
    const t = await navigator.clipboard.readText();
    if (t) await addText(t, how); else if (how === 'manual') toast('Буфер порожній');
  } catch (e) { if (how === 'manual') toast('Немає доступу до буфера: дозвольте його в налаштуваннях браузера', true); }
}
let lastAutoRead = store.get('lastAutoRead', '');
async function readOnOpen() {
  if (native || !opt.readOnOpen || !opt.sync || !S || !vault || document.visibilityState !== 'visible') return;
  try {
    const t = ANDROID ? ANDROID.readClipboard() : await navigator.clipboard.readText();
    if (!t) return;
    const hsh = await textHash(t);
    if (hsh === lastAutoRead || hsh === lastWritten) return;
    lastAutoRead = hsh; store.set('lastAutoRead', hsh);
    await addText(t, 'auto');
  } catch {}
}
// Android app: shares arrive natively (the app can read any file), then get encrypted here
let androidShareBusy = false;
async function takeAndroidShare() {
  if (!ANDROID || !S || !vault || androidShareBusy) return;
  androidShareBusy = true;
  try {
    let p;
    for (let i = 0; i < 600; i++) { p = JSON.parse(ANDROID.pendingShare()); if (p.ready) break; await new Promise((r) => setTimeout(r, 200)); }
    if (!p.texts.length && !p.files.length) return;
    let ok = 0, total = 0;
    for (const t of p.texts) { total++; if (await addText(t)) ok++; }
    for (const f of p.files) {
      total++;
      const src = { size: f.size, chunks: Math.ceil(f.size / CHUNK), read: async (i) => b64.dec(ANDROID.readShared(f.id, i * CHUNK, CHUNK)) };
      const kind = f.mime.startsWith('image/') ? 'image' : 'file';
      const thumb = kind === 'image' && f.size < 30 * MB ? new Blob([await readAll(src)], { type: f.mime }) : null;
      if (await addBlob(kind, f.name, f.mime, src, 'manual', thumb)) ok++;
    }
    ANDROID.clearShare();
    if (total && ok === total) toast('Надіслано до спільного буфера');
  } catch (e) { report('android-share: ' + e.message); toast('Не вдалося надіслати: ' + e.message, true); }
  finally { androidShareBusy = false; }
}
window.ucbShareArrived = () => takeAndroidShare();
window.ucbResumed = () => { readOnOpen(); takeAndroidShare(); };
window.ucbNativeError = (m) => toast(m, true);
window.ucbNativeInfo = (m) => toast(m);
async function takeShared() {
  const q = new URLSearchParams(location.search);
  const mode = q.get('share');
  if (!mode) return;
  history.replaceState(null, '', location.pathname);
  if (mode === 'failed') report('share-sw: ' + (q.get('err') || ''));
  if (mode === 'failed') return toast('Не вдалося отримати поширене' + (q.get('err') ? ` (${q.get('err')})` : '') + '. Спробуйте ще раз або кнопку «Надіслати з буфера».', true);
  if (mode === 'get') { // GET share target: text/links arrive in the query string
    const known = ['title', 'text', 'url'].map((k) => q.get(k));
    const other = [...q.entries()].filter(([k]) => !['share', 'title', 'text', 'url'].includes(k)).map(([, v]) => v);
    const parts = [...known, ...other].filter((v) => v && v.trim()).filter((v, i, a) => a.indexOf(v) === i);
    report(`share-get: fields=${[...q.keys()].join(',')} lens=${parts.map((v) => v.length).join(',')}`);
    if (!parts.length) return toast(`Отримано порожнє «Поділитися» (поля: ${[...q.keys()].join(', ') || 'немає'})`, true);
    const link = (q.get('url') && q.get('url').trim()) || (parts.length === 1 && isLink(parts[0]) ? parts[0] : '');
    try {
      const it = await (link ? addText(link) : addText(parts.join('\n')));
      if (it) toast('Надіслано до спільного буфера');
    } catch (e) { report('share-get: ' + e.message); toast('Не вдалося надіслати: ' + e.message, true); }
    return;
  }
  try {
    const cache = await caches.open('ucb-share');
    const meta = await (await cache.match('/share/meta'))?.json();
    if (!meta) return report('share-files: no stored share');
    report('share-files: ' + (meta.fields || []).join(', '));
    const text = [meta.title, meta.text, meta.url].filter(Boolean).filter((v, i, a) => a.indexOf(v) === i);
    const link = meta.url || text.find(isLink);
    let ok = 0, total = 0;
    if (link || text.length) { total++; if (await addText(link || text.join('\n'))) ok++; }
    for (let i = 0; i < meta.files; i++) {
      const r = await cache.match('/share/file/' + i);
      if (!r) continue;
      total++;
      const blob = await r.blob();
      if (await addWebFile(new File([blob], decodeURIComponent(r.headers.get('x-name') || 'file'), { type: blob.type }))) ok++;
    }
    await caches.delete('ucb-share');
    if (!total) toast('Отримано порожнє «Поділитися»', true);
    else if (ok === total) toast('Надіслано до спільного буфера');
  } catch (e) { report('share-files: ' + e.message); toast('Не вдалося надіслати: ' + e.message, true); }
}

// ---------- startup ----------
async function start() {
  await openVault(b64.dec(S.key));
  show('main'); renderStatus();
  me = await api('GET', '/api/me').catch(() => null);
  if (!S) return;
  if (me && S.username !== me.username) { S.username = me.username; store.set('session', S); renderStatus(); }
  connect();
  if (!native) { $('#pasteBar').hidden = false; $('#pasteBar .hint').hidden = !isAndroid; takeShared(); readOnOpen(); }
  if (ANDROID) {
    $('#pasteBar .hint').textContent = 'Скопійоване надсилається, коли відкриваєте застосунок, плиткою «Надіслати буфер» у шторці або у фоні (Налаштування → Фонова робота).';
    pushAndroidSession(); takeAndroidShare();
  }
  if (new URLSearchParams(location.search).get('action') === 'paste') { history.replaceState(null, '', location.pathname); pasteFromClipboard(); }
}
function bindMain() {
  $('#q').addEventListener('input', () => { selIdx = 0; render(); });
  $$('#chips .chip').forEach((c) => (c.onclick = () => { filter = c.dataset.f; $$('#chips .chip').forEach((x) => x.classList.toggle('active', x === c)); selIdx = 0; render(); }));
  $('#setBtn').onclick = () => openSettings();
  $('#pasteBtn').onclick = () => pasteFromClipboard();
  const dlg = $('#addDlg');
  $('#addBtn').onclick = () => { $('#addText').value = ''; $('#addFiles').value = ''; dlg.showModal(); $('#addText').focus(); };
  dlg.addEventListener('close', async () => {
    if (dlg.returnValue !== 'ok') return;
    const text = $('#addText').value, files = [...$('#addFiles').files];
    if (text.trim()) await addText(text);
    for (const f of files) await addWebFile(f);
  });
  $('#addFiles').addEventListener('change', () => { if ($('#addFiles').files.length && !$('#addText').value.trim()) { dlg.close('ok'); } });
  // drag & drop files or text onto the window
  document.addEventListener('dragover', (e) => e.preventDefault());
  document.addEventListener('drop', async (e) => {
    e.preventDefault(); if (!S || !vault) return;
    const files = [...(e.dataTransfer?.files || [])];
    if (files.length) for (const f of files) await addWebFile(f);
    else { const t = e.dataTransfer?.getData('text/plain'); if (t) await addText(t); }
  });
  document.addEventListener('keydown', (e) => {
    if ($('#main').hidden || dlg.open) { if (e.key === 'Escape' && !$('#settings').hidden) show('main'); return; }
    const it = visible[selIdx];
    if (e.key === 'ArrowDown') { e.preventDefault(); moveSel(1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); moveSel(-1); }
    else if (e.key === 'Enter' && it) { e.preventDefault(); copyItem(it); }
    else if (e.key === 'Delete' && e.shiftKey && it) { e.preventDefault(); removeItem(it); }
    else if (e.key.toLowerCase() === 'p' && e.ctrlKey && it) { e.preventDefault(); togglePin(it); }
    else if (e.key === 'Escape') { if ($('#q').value) { $('#q').value = ''; render(); } else native?.call('hide_popup').catch(() => {}); }
    else if (e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey && document.activeElement !== $('#q')) $('#q').focus();
  });
  // refresh relative times
  setInterval(() => { if (!$('#main').hidden) render(); }, 60000);
}
async function initNative() {
  native.info = await native.call('session_info').catch(() => ({}));
  native.on('clip', (c) => onCapture(c).catch((e) => console.warn('capture', e)));
  native.on('paste-latest', () => pasteLatest().catch((e) => console.warn('paste', e)));
  native.on('watcher', () => { if (!$('#settings').hidden) renderNativeSettings(); });
  native.on('shown', () => {
    if (!S) return;
    $('#q').value = ''; selIdx = 0; filter = 'all';
    $$('#chips .chip').forEach((x) => x.classList.toggle('active', x.dataset.f === 'all'));
    show('main'); render(); window.focus(); $('#q').focus();
  });
  native.on('tray', (a) => {
    if (a === 'toggle-sync') { opt.sync = !opt.sync; saveOpt(); renderStatus(); pushTray(); toast(opt.sync ? 'Синхронізацію відновлено' : 'Синхронізацію призупинено'); }
    else if (a === 'settings' && S) openSettings('general');
    else if (a === 'devices' && S) openSettings('devices');
    else if (a === 'open' && S) show('main');
    else if (a.startsWith('recent:')) { const it = items.get(a.slice(7)); if (it) copyItem(it, { silent: false }); }
  });
  // popup behaviour: hide when focus leaves (like Win+V)
  window.addEventListener('blur', () => { if (S && !$('#main').hidden && !$('#addDlg').open) native.call('hide_popup').catch(() => {}); });
  applyHotkeys();
  syncAutostart();
  setTimeout(() => checkUpdate('startup'), 20000);
  setInterval(() => checkUpdate('periodic'), 6 * 3600 * 1000);
}
// autostart is on by default; keep the OS entry in line with the setting
async function syncAutostart() {
  const a = TAURI.autostart; if (!a) return;
  try { if ((await a.isEnabled()) !== !!opt.autostart) await (opt.autostart ? a.enable() : a.disable()); } catch (e) { console.warn('autostart', e); }
}
// Updates come from the same server the app syncs with, signed by the release key.
let updating = false;
// mode: 'manual' (button) | 'startup' | 'periodic'
async function checkUpdate(mode) {
  const manual = mode === 'manual';
  if (!S || updating) return;
  const out = $('#updInfo');
  try {
    if (manual) out.textContent = 'Перевірка…';
    const u = await native.call('check_update', { server: S.server });
    if (!u) { if (manual) out.textContent = `Встановлено останню версію (${native.info.version})`; return; }
    out.textContent = `Доступна версія ${u.version}`;
    if (!manual && !opt.autoUpdate) { notice(`Доступне оновлення ${u.version} — Налаштування → Система`); return; }
    // Linux installs via pkexec (password prompt): only right after start, never in the middle of work
    if (mode === 'periodic' && native.info.os === 'linux') { notice(`Доступне оновлення ${u.version} — встановиться при наступному запуску або в Налаштуваннях`); return; }
    updating = true;
    out.textContent = `Встановлення ${u.version}…` + (native.info.os === 'linux' ? ' Система попросить пароль адміністратора.' : '');
    await native.call('install_update'); // restarts the app on success
  } catch (e) {
    out.textContent = 'Не вдалося оновити: ' + (e.message || e);
    if (!manual) console.warn('update', e);
  } finally { updating = false; }
}

// ---------- "get the app" banner (browser visits only) ----------
const DOWNLOADS = { windows: 'download/universal-clipboard-windows-x64-setup.exe', linux: 'download/universal-clipboard-debian-amd64.deb', android: 'download/universal-clipboard-android.apk' };
let installPrompt = null;
function clientOS() {
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return 'android';
  if (/Windows/i.test(ua)) return 'windows';
  if (/Linux|X11/i.test(ua) && !/CrOS/i.test(ua)) return 'linux';
  return null; // macOS / iOS: no app yet, the web version is all there is
}
async function renderGetApp() {
  const box = $('#getApp'), os = clientOS();
  const installed = matchMedia('(display-mode: standalone)').matches;
  if (native || ANDROID || installed || !os || store.get('getAppDismissed', false)) { box.hidden = true; return; }
  const btn = $('#gaBtn');
  btn.onclick = null; btn.removeAttribute('href'); btn.removeAttribute('download');
  const apk = os === 'android' && await fetch(DOWNLOADS.android, { method: 'HEAD' }).then((r) => r.ok).catch(() => false);
  if (apk) {
    $('#gaTitle').textContent = 'Застосунок для Android';
    $('#gaText').textContent = 'Фото з галереї, плитка «Надіслати буфер», робота у фоні';
    btn.hidden = false; btn.textContent = 'Завантажити'; btn.href = DOWNLOADS.android; btn.setAttribute('download', '');
  } else if (os === 'android') {
    $('#gaTitle').textContent = 'Встановіть застосунок';
    $('#gaText').textContent = installPrompt
      ? 'Іконка на екрані і пункт у меню «Поділитися»'
      : 'Chrome → меню ⋮ → «Встановити застосунок»: з\'явиться пункт у «Поділитися»';
    btn.hidden = !installPrompt;
    btn.textContent = 'Встановити';
    btn.onclick = async () => { installPrompt.prompt(); await installPrompt.userChoice.catch(() => {}); installPrompt = null; renderGetApp(); };
  } else {
    const url = DOWNLOADS[os];
    const ok = await fetch(url, { method: 'HEAD' }).then((r) => r.ok).catch(() => false);
    if (!ok) { box.hidden = true; return; }
    $('#gaTitle').textContent = os === 'windows' ? 'Застосунок для Windows' : 'Застосунок для Debian / Ubuntu';
    $('#gaText').textContent = 'Сам надсилає скопійоване, відкривається по Ctrl+Alt+V';
    btn.hidden = false; btn.textContent = 'Завантажити'; btn.href = url; btn.setAttribute('download', '');
  }
  box.hidden = false;
}
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installPrompt = e; renderGetApp(); });
window.addEventListener('appinstalled', () => { installPrompt = null; $('#getApp').hidden = true; });

async function boot() {
  applyTheme();
  $('#gaClose').onclick = () => { store.set('getAppDismissed', true); $('#getApp').hidden = true; };
  renderGetApp();
  $$('[data-native]').forEach((el) => (el.hidden = !native));
  $$('[data-web]').forEach((el) => (el.hidden = !!native));
  $$('[data-android]').forEach((el) => (el.hidden = !ANDROID));
  if (ANDROID) $$('[data-web]').forEach((el) => { if (el.querySelector('a[href^="download/"]')) el.hidden = true; });
  $$('#setup .tab').forEach((t) => (t.onclick = () => setAuthMode(t.dataset.mode)));
  $('#srvCheck').onclick = (e) => { e.preventDefault(); checkServer(); };
  $('#authForm').addEventListener('submit', submitAuth);
  bindMain(); bindSettings();
  if (native) await initNative();
  else if (!ANDROID && 'serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  document.addEventListener('visibilitychange', readOnOpen);
  // phones switch networks a lot: drop the socket when offline, reconnect right away when back
  window.addEventListener('offline', () => ws && ws.close());
  window.addEventListener('online', () => { wsBackoff = 1000; connect(); });
  window.addEventListener('focus', readOnOpen);
  if (S && S.token) start().catch((e) => toast(e.message, true)); else toSetup();
}
boot();
