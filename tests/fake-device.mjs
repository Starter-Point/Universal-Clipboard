// Minimal second device speaking the same protocol and crypto as web/app.js.
// node fake-device.mjs <server> register|pair|add <text>|list   (state in /tmp/fake-device.json)
import { webcrypto as wc } from 'node:crypto';
import fs from 'node:fs';

const [, , SRV, cmd, arg] = process.argv;
const subtle = wc.subtle, enc = new TextEncoder(), dec = new TextDecoder();
const STATE = '/tmp/fake-device.json';
const hex = (u) => Buffer.from(u).toString('hex');
const b64 = (u) => Buffer.from(u).toString('base64');
const rnd = (n) => wc.getRandomValues(new Uint8Array(n));
const hmac = async (k, d) => new Uint8Array(await subtle.sign('HMAC', await subtle.importKey('raw', k, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), typeof d === 'string' ? enc.encode(d) : d));
const aes = (raw) => subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function seal(key, data, aad) {
  const iv = rnd(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, typeof data === 'string' ? enc.encode(data) : data));
  return Buffer.concat([iv, ct]);
}
const unseal = async (key, d, aad) => new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: d.subarray(0, 12), additionalData: enc.encode(aad) }, key, d.subarray(12)));
async function api(method, path, body, tok) {
  const r = await fetch(SRV + path, { method, headers: { 'Content-Type': 'application/json', ...(tok ? { Authorization: 'Bearer ' + tok } : {}) }, body: body && JSON.stringify(body) });
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${await r.text()}`);
  return r.status === 204 ? null : (r.headers.get('content-type') || '').includes('json') ? r.json() : new Uint8Array(await r.arrayBuffer());
}
const st = fs.existsSync(STATE) ? JSON.parse(fs.readFileSync(STATE)) : {};
const raw = st.key && Buffer.from(st.key, 'base64');

if (cmd === 'register') {
  const user = 'desk', pass = 'desktop-test-pass';
  const base = await subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  const master = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('ucb:' + user), iterations: 600000 }, base, 256));
  const key = rnd(32);
  const wrappedKey = b64(await seal(await aes(await hmac(master, 'ucb-wrap')), key, 'vault'));
  const r = await api('POST', '/api/register', { username: user, authKey: hex(await hmac(master, 'ucb-auth')), wrappedKey, device: { name: 'Device A', platform: 'web' } });
  fs.writeFileSync(STATE, JSON.stringify({ token: r.token, key: b64(key) }));
  console.log('registered');
} else if (cmd === 'pair') {
  const secret = rnd(10);
  const id = hex(new Uint8Array(await subtle.digest('SHA-256', secret))).slice(0, 32);
  await api('POST', '/api/pair', { id, wrapped: b64(await seal(await aes(await hmac(secret, 'ucb-pair')), raw, 'vault')) }, st.token);
  const A = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  const bits = [...secret].map((b) => b.toString(2).padStart(8, '0')).join('');
  console.log(bits.match(/.{5}/g).map((b) => A[parseInt(b, 2)]).join('').match(/.{4}/g).join('-'));
} else if (cmd === 'add') {
  const hash = hex(await hmac(await hmac(raw, 'ucb-hash'), 'text\0' + arg));
  const meta = b64(await seal(await aes(raw), JSON.stringify({ kind: /^https?:/.test(arg) ? 'link' : 'text', text: arg }), 'meta'));
  await api('POST', '/api/items', { hash, meta, chunks: 0, size: 0 }, st.token);
  console.log('added');
} else if (cmd === 'list') {
  const k = await aes(raw);
  const r = await api('GET', '/api/items?since=0', null, st.token);
  const devs = new Map((await api('GET', '/api/devices', null, st.token)).devices.map((d) => [d.id, d.name]));
  for (const it of r.items.sort((a, b) => b.updated - a.updated)) {
    const m = JSON.parse(dec.decode(await unseal(k, Buffer.from(it.meta, 'base64'), 'meta')));
    let extra = '';
    if (it.chunks) { // verify the blob decrypts too
      const parts = [];
      for (let i = 0; i < it.chunks; i++) parts.push(await unseal(k, await api('GET', `/api/items/${it.id}/chunks/${i}`, null, it.token || st.token), `${m.bid}:${i}:${it.chunks}`));
      const blob = Buffer.concat(parts);
      extra = ` [${blob.length} bytes${m.kind === 'image' ? ' png=' + (blob.subarray(1, 4).toString() === 'PNG') : ''}]`;
    }
    console.log(`${m.kind}\t${devs.get(it.device) || '?'}\t${m.kind === 'text' || m.kind === 'link' ? m.text : m.name || '(image)'}${extra}`);
  }
}
