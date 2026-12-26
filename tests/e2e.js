// Browser end-to-end check of the web/PWA client against a running server.
// Usage (in the Playwright image): node e2e.js http://server:8080 /out
const { chromium } = require('/pw/node_modules/playwright');
const assert = require('assert');
const fs = require('fs');

const zlib = require('zlib');
function makePng(w, h) { // a real gradient PNG
  const raw = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const o = y * (w * 3 + 1) + 1 + x * 3; raw[o] = 30 + x; raw[o + 1] = 110 + y; raw[o + 2] = 235; }
  const chunk = (t, d) => { const len = Buffer.alloc(4); len.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(zlib.crc32(td)); return Buffer.concat([len, td, c]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
const SRV = process.argv[2], OUT = process.argv[3] || '/out';
(async () => {
  const browser = await chromium.launch({ args: [`--unsafely-treat-insecure-origin-as-secure=${SRV}`] });
  const mk = async (opts = {}) => {
    const ctx = await browser.newContext({ viewport: { width: 420, height: 620 }, ...opts });
    await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: SRV });
    const p = await ctx.newPage();
    p.on('console', (m) => m.type() === 'error' && console.error('CONSOLE', m.text()));
    p.on('pageerror', (e) => { console.error('PAGE ERROR', e.message); process.exitCode = 1; });
    await p.goto(SRV + '/');
    (globalThis.pages ||= []).push(p);
    return p;
  };
  const shot = (p, name) => p.screenshot({ path: `${OUT}/${name}.png` });

  // --- device A: register ---
  const a = await mk({ colorScheme: 'light' });
  await a.waitForSelector('#setup:not([hidden])');
  await a.click('#srvCheck');
  await a.waitForFunction(() => document.querySelector('#srvStatus').textContent.includes('✓'));
  await a.click('[data-mode=register]');
  await a.fill('#user', 'tester'); await a.fill('#pass', 'correct horse'); await a.fill('#pass2', 'correct horse');
  await a.fill('#devName', 'Робочий ПК');
  await shot(a, '01-setup-register');
  await a.click('#authBtn');
  await a.waitForSelector('#main:not([hidden])', { timeout: 30000 }).catch(async (e) => { console.error('authErr:', await a.textContent('#authErr'), await a.textContent('#srvStatus')); throw e; });
  await a.waitForFunction(() => document.querySelector('#statusText').textContent === 'Синхронізовано');

  // add text, a link and an image via the "+" dialog
  const addText = async (p, t) => { await p.click('#addBtn'); await p.fill('#addText', t); await p.click('#addOk'); };
  await addText(a, 'Привіт з робочого ПК 👋');
  await addText(a, 'https://example.com/docs/getting-started?from=clipboard');
  await addText(a, 'function hello() {\n  return "world";\n}');
  const png = makePng(160, 90);
  await a.click('#addBtn');
  await a.setInputFiles('#addFiles', { name: 'blue.png', mimeType: 'image/png', buffer: png });
  await a.click('#addBtn');
  await a.setInputFiles('#addFiles', { name: 'report.pdf', mimeType: 'application/pdf', buffer: Buffer.from(Array.from({ length: 9000000 }, (_, i) => (i * 31) & 255)) }); // 3 chunks
  await a.waitForFunction(() => document.querySelectorAll('#list .item').length === 5, null, { timeout: 15000 });
  // duplicate text is bumped, not duplicated
  await addText(a, 'Привіт з робочого ПК 👋');
  await a.waitForTimeout(800);
  assert.strictEqual(await a.locator('#list .item').count(), 5, 'duplicate created a new item');
  assert.match(await a.locator('#list .item').first().textContent(), /Привіт/);

  // --- pairing code for device B ---
  await a.click('#setBtn'); await a.click('[data-tab=devices]'); await a.click('#pairBtn');
  await a.waitForSelector('#pairOut:not([hidden])');
  const code = (await a.textContent('#pairCodeOut')).trim();
  assert.match(code, /^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$/);

  const b = await mk({ colorScheme: 'dark', viewport: { width: 400, height: 760 }, userAgent: 'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140 Mobile Safari/537.36', isMobile: true, hasTouch: true });
  await b.click('[data-mode=pair]');
  await b.fill('#pairCode', code.toLowerCase());
  await b.click('#authBtn');
  await b.waitForSelector('#main:not([hidden])', { timeout: 30000 });
  await b.waitForFunction(() => document.querySelectorAll('#list .item').length === 5, null, { timeout: 15000 });
  // the server only ever stored ciphertext; B decrypts with the key received via the code
  assert.match(await b.locator('#list').textContent(), /Привіт з робочого ПК/);
  await b.waitForFunction(() => document.querySelector('#list img'));
  await shot(b, '03-android-list-dark');

  // live push: A adds, B sees it without reload
  await a.click('#backBtn');
  await addText(a, 'Живе оновлення');
  await b.waitForFunction(() => document.querySelector('#list .item .pv').textContent === 'Живе оновлення', null, { timeout: 10000 });

  // B copies a text item → system clipboard
  await b.locator('#list .item', { hasText: 'Привіт' }).click();
  assert.strictEqual(await b.evaluate(() => navigator.clipboard.readText()), 'Привіт з робочого ПК 👋');
  // B sends its clipboard via the paste button; A receives it
  await b.evaluate(() => navigator.clipboard.writeText('Текст з телефона'));
  await b.click('#pasteBtn');
  await a.waitForFunction(() => document.querySelector('#list .item .pv').textContent === 'Текст з телефона', null, { timeout: 10000 });
  // device names: A sees the phone's name next to the item
  assert.match(await a.locator('#list .item .meta').first().textContent(), /Pixel 9/);

  // file download on B decrypts the chunks
  const [dl] = await Promise.all([b.waitForEvent('download'), b.locator('#list .item', { hasText: 'report.pdf' }).locator('[title="Завантажити"]').click()]);
  const got = fs.readFileSync(await dl.path());
  assert.strictEqual(got.length, 9000000); for (const i of [0, 4194303, 4194304, 8999999]) assert.strictEqual(got[i], (i * 31) & 255);

  // search + filters
  await a.fill('#q', 'example');
  assert.strictEqual(await a.locator('#list .item').count(), 1);
  await a.fill('#q', '');
  await a.click('[data-f=image]');
  assert.strictEqual(await a.locator('#list .item').count(), 1);
  await a.click('[data-f=all]');

  // pin, then delete propagates to B
  await a.locator('#list .item', { hasText: 'function hello' }).hover();
  await a.locator('#list .item', { hasText: 'function hello' }).locator('[title="Закріпити"]').click();
  await a.locator('#list .item', { hasText: 'Живе оновлення' }).hover();
  await a.locator('#list .item', { hasText: 'Живе оновлення' }).locator('[title="Видалити"]').click();
  await b.waitForFunction(() => !document.querySelector('#list').textContent.includes('Живе оновлення'), null, { timeout: 10000 });
  await a.locator('#list .item').nth(1).hover();
  await shot(a, '02-desktop-list-light');

  // settings screens
  await a.click('#setBtn');
  await a.waitForFunction(() => document.querySelector('#sUsage').textContent.length > 0);
  await shot(a, '04-settings-general');
  await a.click('[data-tab=devices]');
  await a.waitForFunction(() => document.querySelectorAll('#devList .dev').length === 2);
  await shot(a, '05-settings-devices');

  // revoke B from A → B is logged out
  a.once('dialog', (d) => d.accept());
  await a.locator('#devList .dev', { hasText: 'Pixel 9' }).locator(`[title="Від'єднати"]`).click();
  await b.waitForSelector('#setup:not([hidden])', { timeout: 40000 });
  assert.match(await b.textContent('#authErr'), /від'єднано/);
  await shot(b, '06-android-revoked');

  // log in again on B with the password (other path to the vault key)
  await b.click('[data-mode=login]');
  await b.fill('#user', 'TESTER'); await b.fill('#pass', 'wrong password');
  await b.click('#authBtn');
  await b.waitForFunction(() => document.querySelector('#authErr').textContent.includes('Неправильне'), null, { timeout: 30000 });
  await b.fill('#pass', 'correct horse'); await b.click('#authBtn');
  await b.waitForSelector('#main:not([hidden])', { timeout: 30000 });
  await b.waitForFunction(() => document.querySelectorAll('#list .item').length >= 5);

  // unstable network: B goes offline, its copy is queued, both sides catch up on reconnect
  await b.context().setOffline(true);
  await b.waitForFunction(() => document.querySelector('#statusText').textContent.includes('Немає'), null, { timeout: 15000 });
  await a.click('#backBtn');
  await addText(a, 'Поки телефон офлайн');
  await b.evaluate(() => navigator.clipboard.writeText('Скопійовано офлайн'));
  await b.click('#pasteBtn');
  await b.context().setOffline(false);
  await b.waitForFunction(() => document.querySelector('#list').textContent.includes('Поки телефон офлайн'), null, { timeout: 40000 });
  await a.waitForFunction(() => document.querySelector('#list').textContent.includes('Скопійовано офлайн'), null, { timeout: 20000 });

  // share target: POST /share through the service worker
  await b.reload(); await b.waitForFunction(() => navigator.serviceWorker.controller, null, { timeout: 10000 });
  await b.evaluate(async () => {
    const fd = new FormData(); fd.append('title', 'Стаття'); fd.append('url', 'https://news.example.org/a/1');
    const r = await fetch('/share', { method: 'POST', body: fd }); location.href = r.url;
  });
  await a.waitForFunction(() => document.querySelector('#list').textContent.includes('news.example.org'), null, { timeout: 15000 });
  // share a photo (file) through the service worker
  await b.waitForFunction(() => navigator.serviceWorker.controller, null, { timeout: 10000 });
  await b.evaluate(async (bytes) => {
    const fd = new FormData(); fd.append('files', new File([new Uint8Array(bytes)], 'photo-from-gallery.png', { type: 'image/png' }));
    const r = await fetch('/share', { method: 'POST', body: fd }); location.href = r.url;
  }, [...makePng(64, 48)]);
  await a.waitForFunction(() => document.querySelector('#list').textContent.includes('photo-from-gallery.png'), null, { timeout: 20000 });

  // share target via GET (Samsung Internet): /share?title=&text=&url= → page → encrypted upload
  await b.goto(SRV + '/share?title=' + encodeURIComponent('Новина') + '&url=' + encodeURIComponent('https://samsung.example.com/x'));
  await a.waitForFunction(() => document.querySelector('#list').textContent.includes('samsung.example.com'), null, { timeout: 15000 });

  // admin: the first account manages registration and everyone's limits (its own too)
  await a.click('#setBtn');
  await a.waitForSelector('#adminTab:not([hidden])');
  await a.click('[data-tab=admin]');
  await a.waitForFunction(() => document.querySelectorAll('#aUsers > li').length === 1);
  await a.selectOption('#aReg', 'open');
  await a.click('#aSave');
  await a.waitForFunction(() => document.querySelector('#toast').textContent.includes('збережено'));
  const c = await mk({ colorScheme: 'dark' });
  await c.click('[data-mode=register]');
  await c.fill('#user', 'second'); await c.fill('#pass', 'second password'); await c.fill('#pass2', 'second password');
  await c.click('#authBtn');
  await c.waitForSelector('#main:not([hidden])', { timeout: 30000 });
  await c.click('#setBtn');
  assert.ok(await c.locator('#adminTab').isHidden(), 'second user must not see the admin tab');
  await c.click('#backBtn');
  // admin gives the second user a 1 MB file limit
  await a.click('[data-tab=devices]'); await a.click('[data-tab=admin]');
  await a.waitForFunction(() => document.querySelectorAll('#aUsers > li').length === 2);
  const row = a.locator('#aUsers > li', { hasText: 'second' });
  await row.locator('input').first().fill('1');
  await row.locator('text=Зберегти').click();
  await a.waitForFunction(() => document.querySelector('#toast').textContent.includes('Ліміти збережено'));
  await shot(a, '07-admin');
  await c.reload(); await c.waitForSelector('#main:not([hidden])');
  await c.click('#addBtn');
  await c.setInputFiles('#addFiles', { name: 'big.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(2 << 20, 1) });
  await c.waitForFunction(() => /більший за ліміт|більший за ваш ліміт/.test(document.querySelector('#toast').textContent), null, { timeout: 15000 });

  // second user changes the password (other sessions signed out), then logs in with the new one
  await c.click('#setBtn');
  await c.click('.pwd summary');
  await c.fill('#pwOld', 'wrong password'); await c.fill('#pwNew', 'brand new pass'); await c.fill('#pwNew2', 'brand new pass');
  await c.click('#pwBtn');
  await c.waitForFunction(() => document.querySelector('#pwMsg').textContent.includes('неправильний'), null, { timeout: 30000 });
  await c.fill('#pwOld', 'second password'); await c.click('#pwBtn');
  await c.waitForFunction(() => document.querySelector('#pwMsg').textContent.startsWith('Пароль змінено'), null, { timeout: 30000 });
  await c.evaluate(() => localStorage.clear()); await c.reload();
  await c.waitForSelector('#setup:not([hidden])');
  await c.fill('#user', 'second'); await c.fill('#pass', 'brand new pass');
  await c.click('#authBtn');
  await c.waitForSelector('#main:not([hidden])', { timeout: 30000 });

  // icons for the manifest
  const ic = await browser.newPage();
  for (const s of [192, 512]) {
    await ic.setViewportSize({ width: s, height: s });
    await ic.goto(SRV + '/icon.svg');
    await ic.screenshot({ path: `${OUT}/icon-${s}.png`, omitBackground: true });
  }
  await browser.close();
  console.log(process.exitCode ? 'E2E FAILED (page errors)' : 'E2E OK');
})().catch(async (e) => { console.error(e); for (const [i, p] of (globalThis.pages || []).entries()) await p.screenshot({ path: `${OUT}/fail-${i}.png` }).catch(() => {}); process.exit(1); });
