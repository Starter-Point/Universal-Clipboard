// Service worker: makes the app installable and receives Android "Share" (Web Share Target).
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method === 'POST' && url.pathname.endsWith('/share')) {
    // no request.clone(): teeing a file-backed share body makes Chrome fail with "Failed to fetch"
    e.respondWith(takeShare(e.request).catch((err) => fail(e.request, String((err && err.message) || err))));
  }
});

const fail = (req, msg) => Response.redirect(new URL('./?share=failed&err=' + encodeURIComponent(msg.slice(0, 300)), req.url).href, 303);

// Every field is taken whatever the browser called it: strings are text, the rest are files.
async function readShare(req) {
  const fd = await req.formData();
  const out = { title: '', text: '', url: '', files: [], fields: [] };
  const extra = [];
  for (const [k, v] of fd.entries()) {
    if (typeof v === 'string') {
      out.fields.push(`${k}=${v.length}`);
      if (k === 'title' || k === 'text' || k === 'url') out[k] = v; else if (v.trim()) extra.push(v);
    } else {
      out.fields.push(`${k}:${v.type || '?'}:${v.size}`);
      out.files.push(v);
    }
  }
  if (extra.length) out.text = [out.text, ...extra].filter(Boolean).join('\n');
  return out;
}

// Files go into Cache Storage; the page picks them up from /?share=1 and uploads them encrypted.
// Text/links travel in the URL (/?share=get) like the GET variant.
async function takeShare(req) {
  const s = await readShare(req);
  const files = s.files.filter((f) => f.size > 0);
  if (s.files.length && !files.length) throw new Error('файл прийшов порожнім (' + s.fields.join(', ') + ') — застосунок, з якого ділились, не дав браузеру доступу до файлу');
  if (!files.length && !s.title && !s.text && !s.url) throw new Error('порожньо; поля: ' + (s.fields.join(', ') || 'немає'));
  if (!files.length) {
    return Response.redirect(new URL('./?' + new URLSearchParams({ share: 'get', title: s.title, text: s.text, url: s.url }), req.url).href, 303);
  }
  await caches.delete('ucb-share');
  const cache = await caches.open('ucb-share');
  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    // read it here: a failure is reported now instead of after the redirect
    const data = await f.arrayBuffer();
    await cache.put('/share/file/' + i, new Response(data, { headers: { 'content-type': f.type || 'application/octet-stream', 'x-name': encodeURIComponent(f.name || 'file') } }));
  }
  const meta = { title: s.title, text: s.text, url: s.url, files: files.length, fields: s.fields };
  await cache.put('/share/meta', new Response(JSON.stringify(meta), { headers: { 'content-type': 'application/json' } }));
  return Response.redirect(new URL('./?share=1', req.url).href, 303);
}
