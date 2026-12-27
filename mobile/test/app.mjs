// The full Android app on an emulated phone, with a second, real Drop in this computer's Chrome as the friend.
//   node mobile/test/app.mjs [files | system]      (one half, or everything; the emulator is running and the test build installed)
// The site is a stand-in on this computer (with the real notification function); the relay is the real one.
import fs from 'node:fs'; import http from 'node:http'; import os from 'node:os'; import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process'; import { createHash } from 'node:crypto'; import webpush from 'web-push';
const W = ms => new Promise(r => setTimeout(r, ms)), APP = 'com.houseofchirag.drop', SITE = 'http://localhost:8772';
const adb = (...a) => { try { return execFileSync('adb', a, { encoding: 'utf8', timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { return String(e.stdout || '') + String(e.stderr || ''); } };
const sh = c => adb('shell', c), shot = n => fs.writeFileSync(`shot-app-${n}.png`, execFileSync('adb', ['exec-out', 'screencap', '-p'], { maxBuffer: 5e7 }));
const until = async (what, f, ms = 40000) => { const t = Date.now(); let v; while (Date.now() - t < ms) { try { v = await f(); } catch (e) { v = null; } if (v) return v; await W(700); } throw new Error('waited too long for: ' + what); };
const ok = t => console.log('ok   ' + t);

// ---- the site
const vapid = webpush.generateVAPIDKeys(); Object.assign(process.env, { VAPID_PUBLIC_KEY: vapid.publicKey, VAPID_PRIVATE_KEY: vapid.privateKey });
const pingFn = (await import('../../netlify/functions/ping.mjs')).default;
const csp = /Content-Security-Policy = "(.*)"/.exec(fs.readFileSync('netlify.toml', 'utf8'))[1];
const types = { js: 'application/javascript', css: 'text/css', html: 'text/html', png: 'image/png', webmanifest: 'application/manifest+json' };
let mode = 'same', newest = 0, appPage = ''; const asked = [], pings = []; // asked: what the app fetched from the site
http.createServer((q, r) => {
  const p = new URL(q.url, 'http://x').pathname, ua = q.headers['user-agent'] || ''; let s = '';
  if (/DropApp|okhttp/.test(ua)) asked.push(p);
  q.on('data', d => s += d); q.on('end', async () => {
    if (p === '/api/ping') { const res = await pingFn(new Request('http://x' + q.url, { method: q.method, headers: { 'content-type': 'application/json' }, body: q.method === 'POST' ? s : undefined })); const t = await res.text(); if (q.method === 'POST') pings.push(t); r.statusCode = res.status; r.setHeader('content-type', 'application/json'); r.end(t); return; }
    if (p === '/android.json') { r.setHeader('content-type', 'application/json'); r.end(`{"version":${newest}}`); return; }
    if (p.startsWith('/api/')) { r.setHeader('content-type', 'application/json'); r.end('{"items":[]}'); return; }
    try {
      const f = 'web' + (p === '/' ? '/index.html' : p === '/app' ? '/app.html' : p); if (p === '/app') appPage = ua; let d = fs.readFileSync(f); r.setHeader('content-type', types[f.split('.').pop()] || 'application/octet-stream');
      if (p === '/') r.setHeader('content-security-policy', csp);
      if (mode !== 'same' && p === '/sw.js') d = String(d).replace(/phone-drop-v\d+/, 'phone-drop-v' + (mode === 'newer' ? 9001 : 9002));
      if (mode === 'newer' && p === '/drop.js') d = d + '\nwindow.__newer = 1;';
      if (mode === 'broken' && p === '/drop.js') d = 'this is not javascript';
      if (p === '/') d = String(d).replace('</body>', '<script async src="/.netlify/scripts/hud?variant=public" data-nf-variant="public"></script></body>'); // as the live site's host does
      r.end(d);
    } catch (e) { r.statusCode = 404; r.end(); }
  });
}).listen(8772);

// ---- driving a page
const pageOf = port => ({ port, async run(js) {
  const tab = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(x => x.type === 'page' && x.url.startsWith(SITE)); if (!tab) throw new Error('no page on ' + port);
  const w = new WebSocket(tab.webSocketDebuggerUrl); await new Promise((r, j) => { w.onopen = r; w.onerror = () => j(new Error('devtools')); });
  const out = await new Promise((r, j) => { const t = setTimeout(() => j(new Error('the page did not answer')), 60000); w.onmessage = m => { const d = JSON.parse(m.data); if (d.id === 1) { clearTimeout(t); r(d.result || d.error); } }; w.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: { expression: `(async()=>{const W=ms=>new Promise(r=>setTimeout(r,ms)), $=i=>document.getElementById(i);${js}})()`, awaitPromise: true, returnByValue: true, userGesture: true } })); });
  w.close(); if (!out.result || out.exceptionDetails) throw new Error(JSON.stringify(out).slice(0, 600)); return out.result.value; } });
const phone = pageOf(9333), pc = pageOf(9444);
const start = async () => { sh(`am start -W -n ${APP}/.MainActivity`); await hook(); };
const hook = () => until('Drop to open in the app', async () => { const id = sh('pidof ' + APP).trim(); if (!id) return false; adb('forward', 'tcp:9333', 'localabstract:webview_devtools_remote_' + id); return await phone.run('return document.readyState === "complete"'); }, 60000);
const kill = async () => { sh('am force-stop ' + APP); await W(1500); };
const setup = (p, name) => p.run(`if (!__drop.me()) { delete window.PublicKeyCredential; for (let i = 0; i < 40 && $('setup').hidden; i++) await W(250); $('setupName').value = '${name}'; $('setupForm').requestSubmit(); for (let i = 0; i < 60 && !__drop.me(); i++) await W(250); } await W(1500); return { id: __drop.me().id, pub: __drop.me().pub }`);
const befriend = (p, o, name) => p.run(`__drop.friends()['${o.id}'] = { id: '${o.id}', name: '${name}', pub: '${o.pub}', confirmed: true, added: Date.now() }; dispatchEvent(new Event('online')); __drop.setPush && 0; return 1`);
const save = p => p.run(`await new Promise((res, j) => { const r = indexedDB.open('pr-drop', 1); r.onerror = j; r.onsuccess = () => { const t = r.result.transaction('kv', 'readwrite'); t.objectStore('kv').put(__drop.friends(), 'friends'); t.oncomplete = res; t.onerror = j; }; }); return 1`);
const press = (p, text, within = 'body') => p.run(`for (let i = 0; i < 60; i++) { const b = [...document.querySelectorAll('${within} button')].find(b => b.offsetParent && b.textContent.includes('${text}')); if (b) { b.click(); return 1; } await W(500); } throw new Error('no button ${text}: ' + [...document.querySelectorAll('button')].filter(b => b.offsetParent).map(b => b.textContent.trim()).join(' / ').slice(0, 400))`);
const xfer = (p, name) => p.run(`const x = [...__drop.xfers.values()].reverse().find(x => x.meta[0].name === '${name}'); return x ? { state: x.state, done: x.done, total: x.total, note: x.note } : null`);
const services = () => sh(`dumpsys activity services ${APP}`), notes = () => sh('dumpsys notification --noredact');
const taskOf = () => (/Task\{\S+ #(\d+)/.exec((sh('dumpsys activity recents').split('\n').find(l => l.includes(APP) && /Task\{/.test(l)) || '')) || [])[1];

let chrome; const failed = [];
const HALF = { files: ['receive', 'background', 'share in', 'share out, camera, back'], system: ['notifications', 'a new app', 'updates'] }[process.argv[2]];
const part = async (name, f) => { if (HALF && !HALF.includes(name)) return; try { await f(); } catch (e) { failed.push(name); console.log(`FAILED ${name}: ${e.message}`); try { shot('failed-' + failed.length); } catch (x) {} console.log(adb('logcat', '-d', '-b', 'crash').slice(-1500)); console.log(adb('logcat', '-d', '-t', '1500').split('\n').filter(l => /houseofchirag|chromium|UnifiedPush|ForegroundService/i.test(l) && !/cr_Video|WindowManager|GcmTask|sandboxed/.test(l)).slice(-14).join('\n')); } };
try {
  sh('settings put global hide_error_dialogs 1'); sh('am set-debug-app --persistent com.android.chrome');
  sh(`echo '_ --disable-fre --no-first-run --no-default-browser-check' > /data/local/tmp/chrome-command-line`); // no welcome screens
  for (let i = 0, calm = 0; i < 40 && calm < 3; i++) { calm = parseFloat(sh('cat /proc/loadavg')) < 4 ? calm + 1 : 0; await W(3000); }
  chrome = spawn('google-chrome', ['--headless=new', '--no-sandbox', '--remote-debugging-port=9444', '--user-data-dir=' + fs.mkdtempSync(os.tmpdir() + '/drop-'), '--disable-features=WebRtcHideLocalIpsWithMdns', SITE + '/'], { stdio: 'ignore' });
  await start(); await until('the friend\u2019s Drop', () => pc.run('return !!window.__drop'));
  console.log('     ' + await phone.run('return navigator.userAgent'));
  const me = await setup(phone, 'Ravi'), them = await setup(pc, 'Asha');
  await befriend(phone, them, 'Asha'); await befriend(pc, me, 'Ravi'); await save(phone); await save(pc);
  await kill(); await start(); await phone.run(`for (let i = 0; i < 40 && !__drop.me(); i++) await W(300); return 1`); // Drop reads its friends from its own storage
  await phone.run(`localStorage.setItem('drop-autoSave', 'true'); return 1`);
  shot('home'); assert.ok(!asked.includes('/drop.js') && !asked.includes('/'), 'Drop came from inside the app: ' + asked); ok('Drop opens from inside the app, not from the internet');
  console.log('     ' + JSON.stringify(await phone.run(`return { standalone: navigator.standalone, notif: Notification.permission, passkeys: 'credentials' in navigator, opfs: !!(await navigator.storage.getDirectory()), persisted: await navigator.storage.persisted() }`)));
  await until('both to be online', async () => (await phone.run(`return $('relayText').textContent`)) === 'Online' && (await pc.run(`return $('relayText').textContent`)) === 'Online');

  await part('receive', async () => {
    const sum = await pc.run(`const d = new TextEncoder().encode('hello '.repeat(50000)); __drop.send('${me.id}', [new File([d], 'small.txt', { type: 'text/plain' })]); return [...new Uint8Array(await crypto.subtle.digest('SHA-256', d))].map(x => x.toString(16).padStart(2, '0')).join('')`);
    await press(phone, 'Accept'); await until('the file in Downloads', () => sh('sha256sum /sdcard/Download/small.txt').startsWith(sum), 60000);
    ok('a file from a friend is received and saved to Downloads, byte for byte');
  });

  await part('background', async () => {
    const sum = await pc.run(`const n = 160 << 20, d = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(d.subarray(i, i + 65536)); const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', d))].map(x => x.toString(16).padStart(2, '0')).join(''); __drop.send('${me.id}', [new File([d], 'big.bin')]); return h`);
    await press(phone, 'Accept'); const at = await until('it to be under way', async () => { const x = await xfer(phone, 'big.bin'); return x && x.state === 'receiving' && x.done > 2e6 && x; }, 60000);
    assert.ok(/WorkService/.test(services()), 'the app says it is busy'); shot('receiving');
    const id = taskOf(); assert.ok(id, 'no task'); console.log('     swiping Drop away: ' + sh('am stack remove ' + id).trim()); sh('input keyevent KEYCODE_HOME'); await W(2500);
    assert.ok(!new RegExp(APP + '/.MainActivity').test(sh('dumpsys activity activities')), 'the screen is gone');
    sh('cmd statusbar expand-notifications'); await W(1500); shot('background'); sh('cmd statusbar collapse'); sh('input keyevent KEYCODE_SLEEP');
    const x = await xfer(phone, 'big.bin'); console.log(`     swiped away at ${Math.round(at.done / at.total * 100)}%, now ${x && Math.round(x.done / x.total * 100)}% (${x && x.state})`); assert.ok(at.done < at.total * 0.9 && x, 'still going when it was swiped away');
    const t = Date.now(); await until('the whole file to arrive', async () => /WorkService/.test(services()) ? (await xfer(phone, 'big.bin')).state === 'done' : true, 420000); await until('the big file in Downloads', () => sh('sha256sum /sdcard/Download/big.bin').startsWith(sum), 40000).catch(e => { throw new Error(e.message + ': ' + sh('ls -la /sdcard/Download') + adb('logcat', '-d').split('\n').filter(l => /houseofchirag/.test(l) && /freez|kill|FGS|died/i.test(l)).slice(-8).join('\n')); }); console.log(`     finished ${Math.round((Date.now() - t) / 1000)} s later`);
    await until('the app to rest', () => !/WorkService/.test(services()), 40000);
    sh('input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard'); ok('160 MB keeps arriving with Drop swiped away and the screen off, and is saved intact; then the app rests');
  });

  await part('share in', async () => {
    await start(); await W(3000);
    sh(`am start -W -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT https://example.com/a-link -n ${APP}/.MainActivity`); await W(2500); shot('share-in');
    await press(phone, 'Share to friends', 'dialog[open]'); await press(phone, 'Asha', 'dialog[open]'); await press(pc, 'Accept'); await until('the link to arrive', async () => (await xfer(pc, 'Shared link.txt'))?.state === 'done', 60000); ok('a link shared from another app is sent to a friend');
    const png = fs.readFileSync('web/icons/icon-512.png'); fs.writeFileSync('photo.png', png); adb('push', 'photo.png', '/sdcard/Pictures/photo.png'); sh('content call --uri content://media --method scan_file --arg /sdcard/Pictures/photo.png'); await W(2000);
    const id = (/_id=(\d+)/.exec(sh(`content query --uri content://media/external/images/media --projection _id --where "_display_name='photo.png'"`)) || [])[1]; assert.ok(id, 'the photo is in the gallery');
    console.log('     ' + sh(`am start -W -a android.intent.action.SEND -t image/png --eu android.intent.extra.STREAM content://media/external/images/media/${id} -d content://media/external/images/media/${id} --grant-read-uri-permission -n ${APP}/.MainActivity`).trim().split('\n').slice(0, 3).join(' | '));
    await press(phone, 'Share to friends', 'dialog[open]'); await press(phone, 'Asha', 'dialog[open]'); await press(pc, 'Accept'); await until('the photo to arrive', async () => { const x = await xfer(pc, 'photo.png'); return x && x.state === 'done' && x.total === png.length; }, 60000); ok('a photo shared from the gallery is sent to a friend');
  });

  await part('share out, camera, back', async () => {
    await phone.run(`await navigator.share({ files: [new File(['hi'], 'out.txt', { type: 'text/plain' })] }); return 1`); await W(2500); shot('share-out');
    assert.ok(/ChooserActivity|ResolverActivity/i.test(sh('dumpsys activity activities | grep -i resumed')), 'Android\u2019s share menu is open'); ok('Share opens Android\u2019s own share menu');
    await until('Drop to be in front again', async () => { if (sh('dumpsys activity activities | grep -i resumed').includes(APP + '/.MainActivity')) return true; sh('input keyevent KEYCODE_BACK'); await W(2500); return false; }); await W(1500);
    assert.equal(await phone.run(`const s = await navigator.mediaDevices.getUserMedia({ video: true }); const n = s.getTracks().map(t => t.kind).sort().join(); s.getTracks().forEach(t => t.stop()); return n`), 'video'); ok('the camera works (for the scanners)');
    await phone.run(`$('settingsBtn').click(); await W(800); return 1`); const before = await phone.run(`return document.querySelectorAll('dialog[open]').length`); shot('settings'); sh('input keyevent KEYCODE_BACK'); await W(1200);
    if (before) assert.equal(await phone.run(`return document.querySelectorAll('dialog[open]').length`), before - 1, 'Back closes what is on top');
    sh('input keyevent KEYCODE_BACK'); await W(2500); assert.ok(!sh('dumpsys activity activities | grep -i resumed').includes(APP), 'Back leaves Drop'); await start(); assert.ok(await phone.run('return !!__drop.me()')); ok(`Back ${before ? 'closes the sheet, then ' : ''}leaves Drop, which stays as it was`);
  });

  await part('notifications', async () => {
    const sub = await phone.run(`const r = await navigator.serviceWorker.ready; const s = await r.pushManager.getSubscription(); if (s) return s.toJSON(); const k = (await (await fetch('/api/ping')).json()).key; return (await r.pushManager.subscribe({ applicationServerKey: k })).toJSON()`);
    assert.ok(sub.endpoint.startsWith('https://fcm.googleapis.com/'), sub.endpoint.slice(0, 60)); await phone.run(`dispatchEvent(new Event('drop-push')); await W(5000); return 1`);
    await until('the friend to learn the address', () => pc.run(`return !!__drop.friends()['${me.id}'].push`), 40000); ok('the phone has a push address, and the friend knows it');
    sh('input keyevent KEYCODE_HOME'); sh('am kill ' + APP); await W(3000); if (sh('pidof ' + APP).trim()) { const id = taskOf(); if (id) sh('am stack remove ' + id); await W(5000); }
    await pc.run(`__drop.send('${me.id}', [new File(['x'], 'later.txt')]); return 1`);
    await until('the notification', () => /Asha wants to send you 1 file/.test(notes()), 60000).catch(e => { throw new Error(e.message + '; pings: ' + pings.join(' ')); });
    sh('cmd statusbar expand-notifications'); await W(1500); shot('notification'); sh('cmd statusbar collapse'); ok('with Drop closed, a friend sending something shows a notification with their name');
    await pc.run(`const f = __drop.friends()['${me.id}']; if (!f.push.loc) throw new Error('the app does not say it knows location pings'); await fetch('/api/ping', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sub: f.push, from: __drop.me().id, count: 0, kind: 'loc' }) }); return 1`);
    await until('the location notification', () => /Asha is sharing their location with you/.test(notes()), 60000); assert.ok(/Asha wants to send you 1 file/.test(notes()), 'the files notification stays'); ok('and so does a friend sharing their location, next to it');
  });

  await part('a new app', async () => {
    await kill(); await start(); await W(6000); assert.equal(await phone.run(`return $('appSheet').open`), false, 'nothing to say when the app is the newest');
    newest = 99; await kill(); await start(); await until('the update message', () => phone.run(`return $('appSheet').open`), 20000); await W(2500); shot('update'); await press(phone, 'Update', '#appSheet');
    await until('the website to open in the browser', () => appPage && !/DropApp/.test(appPage), 40000); await W(4000); shot('update-page'); ok('a newer app is announced when Drop opens, and Update opens the website in the browser');
    await kill(); await start(); await W(6000); assert.equal(await phone.run(`return $('appSheet').open`), false); newest = 0; ok('and it does not ask again the same day');
  });

  await part('updates', async () => {
    mode = 'newer'; await kill(); await start(); await until('the newer Drop to be fetched', () => asked.includes('/vendor/jsQR-1.4.0.js')); await W(3000); assert.equal(await phone.run('return window.__newer || 0'), 0);
    await kill(); await start(); assert.equal(await phone.run('return window.__newer || 0'), 1); assert.ok(await phone.run('for (let i = 0; i < 20 && !__drop.me(); i++) await W(300); return !!__drop.me()')); ok('a newer Drop on the site is picked up by itself, with everything kept');
    assert.equal(await phone.run(`return document.querySelectorAll('script[src*=netlify]').length`), 0, 'only Drop\u2019s own code');
    mode = 'broken'; asked.length = 0; await kill(); await start(); await until('the broken one to be fetched', () => asked.includes('/vendor/jsQR-1.4.0.js')); await W(3000);
    await kill(); await start(); assert.equal(await phone.run('return typeof window.__drop'), 'undefined'); await kill(); await start(); await kill(); asked.length = 0; await start();
    assert.equal(await phone.run('return typeof window.__drop'), 'object'); await W(6000); assert.ok(!asked.includes('/drop.js'), 'and not fetched again'); ok('a broken Drop is dropped again, and the app\u2019s own is used');
  });
  assert.ok(!/com\.houseofchirag\.drop/.test(adb('logcat', '-d', '-b', 'crash')), 'the app crashed at some point'); ok('no crash anywhere');
} catch (e) { failed.push('start'); console.log('FAILED:', e.stack); try { shot('failed'); } catch (x) {} console.log(adb('logcat', '-d', '-b', 'crash').slice(-5000)); console.log(adb('logcat', '-d', '-t', '2000').split('\n').filter(l => /houseofchirag|chromium/i.test(l)).slice(-40).join('\n')); }
if (chrome) chrome.kill();
console.log(failed.length ? '\nfailed: ' + failed.join(', ') : '\nall passed'); process.exit(failed.length ? 1 : 0);
