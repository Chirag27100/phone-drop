// The app on an emulated phone, end to end: hand it a share the way web/drop.js does, put it in the
// background, walk around, and check what the friend receives (decrypted with drop.js's own code).
//   node mobile/test/e2e.mjs android | ios      (the emulator is running and the app installed)
// The mailbox is a stand-in on this computer; the relay is the real one, with throwaway ids.
import fs from 'node:fs'; import http from 'node:http'; import vm from 'node:vm'; import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process'; import { webcrypto as wc } from 'node:crypto';
const kind = process.argv[2], droid = kind === 'android', W = ms => new Promise(r => setTimeout(r, ms));
const src = fs.readFileSync(new URL('../../web/drop.js', import.meta.url), 'utf8');
const pure = src.slice(src.indexOf('// LOCKEY-START'), src.indexOf('// LOCKEY-END'));
const { locKeyBits, locOnly } = new Function('crypto', 'TextEncoder', pure + '; return { locKeyBits, locOnly };')(wc, TextEncoder);
const ctx = vm.createContext({ WebSocket, TextEncoder, TextDecoder, setTimeout, clearTimeout, setInterval, clearInterval, Uint8Array, Math, Date, console, ArrayBuffer, DataView });
ctx.window = ctx.self = ctx.globalThis = ctx; vm.runInContext(fs.readFileSync(new URL('../../web/vendor/mqtt-lite-1.0.js', import.meta.url), 'utf8'), ctx);
const b64u = b => Buffer.from(b).toString('base64url'), rand = n => b64u(wc.getRandomValues(new Uint8Array(n)));
const sh = (c, ...a) => { try { return execFileSync(c, a, { encoding: 'utf8', timeout: droid ? 40000 : 180000, stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { console.log('     (' + [c, ...a].join(' ').slice(0, 90) + ': ' + (e.code || e.status) + ' ' + String(e.stderr || '').slice(0, 300) + ')'); return String(e.stdout || ''); } };
const adb = (...a) => sh('adb', ...a), sim = (...a) => sh('xcrun', 'simctl', ...a), APP = 'com.houseofchirag.drop';

const me = rand(12), friend = rand(12);
const kp = () => wc.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const [a, b] = [await kp(), await kp()];
const pair = async (priv, pub) => ({ hk: await wc.subtle.importKey('raw', await wc.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256), 'HKDF', false, ['deriveBits']), salt: new TextEncoder().encode([me, friend].sort().join('|')) });
const key = await locKeyBits(await pair(a.privateKey, b.publicKey), me, friend); // ours, given to the app
const open = await wc.subtle.importKey('raw', await locKeyBits(await pair(b.privateKey, a.publicKey), me, friend), 'AES-GCM', false, ['decrypt']); // the friend's own
const page = {}; // the real page's own user, once it runs (its key pair with the friend: see below)
const read = async env => { if (env.s !== 'loc') return { t: 'page' }; if (env.f === page.id) return locOnly(JSON.parse(new TextDecoder().decode(await wc.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(env.n, 'base64url'), additionalData: new TextEncoder().encode(`${page.id}>${friend}`) }, page.open, Buffer.from(env.c, 'base64url')))));
  return locOnly(JSON.parse(new TextDecoder().decode(await wc.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(env.n, 'base64url'), additionalData: new TextEncoder().encode(`${me}>${friend}`) }, open, Buffer.from(env.c, 'base64url'))))); };

const got = [], notes = [];
const web = new URL('../../web/', import.meta.url), types = { js: 'application/javascript', css: 'text/css', html: 'text/html', png: 'image/png', webmanifest: 'application/manifest+json' };
http.createServer((q, r) => {
  const p = new URL(q.url, 'http://x').pathname;
  if (q.method === 'GET') { // the real Drop
    if (p.startsWith('/api/')) { r.setHeader('content-type', 'application/json'); r.end('{"items":[]}'); return; }
    try { const f = new URL('.' + (p === '/' ? '/index.html' : p), web); const d = fs.readFileSync(f); r.setHeader('content-type', types[f.pathname.split('.').pop()] || 'application/octet-stream'); r.end(d); } catch (e) { r.statusCode = 404; r.end(); }
    return;
  }
  let s = ''; q.on('data', d => s += d); q.on('end', async () => { try { const o = JSON.parse(s); if (o.slot !== 'loc') { r.end('{"ok":true}'); return; } assert.equal(o.to, friend); notes.push(await read(o.env)); } catch (e) { console.log('mailbox:', e.message); } r.setHeader('content-type', 'application/json'); r.end('{"ok":true}'); }); }).listen(8772);
const c = ctx.mqttLite.connect('wss://broker.emqx.io:8084/mqtt', { clientId: 'e2e-' + rand(6) });
await new Promise(r => c.on('connect', () => { c.subscribe('pr-drop/v1/' + friend); r(); }));
c.on('message', async (t, p) => { try { got.push({ ...await read(JSON.parse(Buffer.from(p).toString())), rx: Date.now() }); } catch (e) { console.log('     (a message that could not be read: ' + e.message + ')'); } });

const link = o => 'houseofchirag-drop://loc?d=' + b64u(JSON.stringify({ v: 1, me, ...o }));
const view = l => droid ? adb('shell', `am start -W -a android.intent.action.VIEW -d '${l}'`) : sim('openurl', 'booted', l);
const share = ms => ({ sid: rand(9), to: friend, name: 'Asha', key: b64u(key), until: Date.now() + ms });
const until = async (what, f, ms) => { const t = Date.now(); while (Date.now() - t < ms) { if (f()) return; await W(500); } throw new Error('waited too long for: ' + what); };
const tap = async text => { for (let i = 0; i < 20; i++) { adb('shell', 'uiautomator dump /sdcard/u.xml'); const x = adb('shell', 'cat /sdcard/u.xml'), m = new RegExp(`text="${text}"[^>]*bounds="\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]"`, 'i').exec(x); if (m) { adb('shell', 'input', 'tap', String((+m[1] + +m[3]) >> 1), String((+m[2] + +m[4]) >> 1)); return; } await W(1000); } throw new Error('no button: ' + text); };
const shot = n => droid ? fs.writeFileSync(`shot-${kind}-${n}.png`, execFileSync('adb', ['exec-out', 'screencap', '-p'], { maxBuffer: 5e7 })) : sim('io', 'booted', 'screenshot', `shot-${kind}-${n}.png`);
const running = () => /ShareService/.test(adb('shell', 'dumpsys', 'activity', 'services', APP));

// These phones run on slow shared computers: let them settle before anything is timed
if (droid) {
  adb('shell', 'settings', 'put', 'global', 'hide_error_dialogs', '1'); // "Pixel Launcher isn't responding" would cover our screens
  for (let i = 0, calm = 0; i < 40 && calm < 3; i++) { const load = parseFloat(adb('shell', 'cat', '/proc/loadavg')); calm = load < 4 ? calm + 1 : 0; await W(3000); }
  adb('shell', 'input keyevent KEYCODE_HOME');
} else for (let i = 0; i < 4 && !/: \d+/.test(sim('launch', 'booted', 'com.apple.Preferences')); i++) await W(5000);
await W(3000); console.log('     the phone is ready');

// Walk north at about 12 m/s
const home = { lat: 51.5007, lon: -0.1246 }; let step = 0, walk;
const fixes = []; const go = () => { step++; const la = home.lat + step * 0.00022; fixes.push(la); sh('adb', 'emu', 'geo', 'fix', String(home.lon), la.toFixed(6), '20', '8'); };
if (droid) { go(); walk = setInterval(go, 2000); } else sim('location', 'booted', 'start', '--speed=12', '--interval=1', `${home.lat},${home.lon}`, `${home.lat + 0.2},${home.lon}`);

try {
  const s1 = share(droid ? 15 * 60e3 : 150e3), l1 = link({ a: 'start', s: 'not-the-secret', shares: [s1] });
  if (droid) {
    view(l1); await W(6000);
    assert.equal(got.length, 0, 'nothing may be sent before it is confirmed'); assert.equal(running(), false);
    shot('confirm'); await tap('Share'); console.log('ok   a link without our secret waits for a yes');
  } else { process.env.SIMCTL_CHILD_DROP_TEST_LINK = l1; process.env.SIMCTL_CHILD_DROP_TEST_SITE = 'http://127.0.0.1:8772'; console.log('    ', sim('launch', 'booted', APP).trim()); }
  await until('the first position', () => got.some(m => typeof m.lat === 'number'), 60000);
  console.log('ok   the friend gets the first position');
  await W(3000); shot('sharing');

  if (droid) { adb('shell', 'input keyevent KEYCODE_HOME'); adb('shell', 'cmd', 'statusbar', 'expand-notifications'); await W(2000); shot('notification'); adb('shell', 'cmd', 'statusbar', 'collapse'); adb('shell', 'am kill-all'); adb('shell', 'input keyevent KEYCODE_SLEEP'); }
  else sim('launch', 'booted', 'com.apple.Preferences');
  await W(5000); const from = Date.now(); await W(75000);
  const m = got.filter(x => x.t === 'loc' && x.rx >= from), gaps = m.slice(1).map((x, i) => x.rx - m[i].rx), max = Math.max(...gaps, 0);
  const moved = (m.at(-1)?.lat - m[0]?.lat) * 111320;
  console.log(`     with the app closed${droid ? ' and the screen off' : ''}: ${m.length} positions in 75 s, longest gap ${(max / 1000).toFixed(1)} s, moved ${Math.round(moved)} m`);
  assert.ok(m.length >= 12, 'about one every 5 seconds or better'); assert.ok(max < 13000); assert.ok(moved > 400);
  if (droid) console.log(`     where the phone went last: ${fixes.slice(-8).map(f => f.toFixed(5)).join(' ')}; what the friend has: ${m.slice(-3).map(x => x.lat.toFixed(5)).join(' ')}`);
  if (droid) assert.ok(m.at(-1).lat > fixes.at(-5) - 0.00003 && m.at(-1).lat < fixes.at(-1) + 0.00003, 'the last position is where the phone really is'); // on the last 8 seconds of the walk (the emulator glides between the points it is given)
  assert.ok(m.every(x => x.sid === s1.sid && x.until === s1.until && Math.abs(x.rx - x.at) < 20000));
  assert.ok(notes.some(n => n.loc && n.loc.sid === s1.sid && typeof n.loc.lat === 'number'));
  console.log('ok   it keeps following with the app closed, and leaves a note for a friend who is offline');

  if (droid) adb('shell', 'input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard');
  if (droid) {
    view(link({ a: 'stop', sids: ['someone-else'] })); await W(3000); assert.ok(!got.some(x => x.t === 'locStop'), 'a wrong id stops nothing');
    view(link({ a: 'stop', sids: [s1.sid] }));
  } else { assert.ok(!got.some(x => x.t === 'locStop')); await W(Math.max(0, s1.until - Date.now())); } // (iOS asks "Open in Drop?", which a script can't tap: the time runs out instead, still in the background)
  await until('the goodbye', () => got.some(x => x.t === 'locStop' && x.sid === s1.sid), 20000);
  await until('the note being cleared', () => notes.at(-1).loc === null, 15000);
  await W(6000); const n = got.length; await W(12000); assert.equal(got.length, n, 'nothing after Stop');
  if (droid) assert.equal(running(), false);
  console.log(`ok   ${droid ? 'Stop' : 'the time running out'} ends it, tells the friend and clears the note`);

  if (droid) { // the time running out, with nobody touching anything; and Stop on the notification
    const s2 = share(40e3); view(link({ a: 'start', shares: [s2] })); await tap('Share');
    await until('positions', () => got.some(x => x.sid === s2.sid && x.t === 'loc'), 25000);
    adb('shell', 'input keyevent KEYCODE_HOME');
    await until('the time to run out', () => got.some(x => x.sid === s2.sid && x.t === 'locStop'), 60000);
    await until('the service to end', () => !running(), 20000);
    assert.ok(!got.some(x => x.sid === s2.sid && x.t === 'loc' && x.rx > s2.until + 6000)); console.log('ok   it ends by itself when the time is up');
    const s3 = share(10 * 60e3); view(link({ a: 'start', shares: [s3] })); await tap('Share');
    await until('positions', () => got.some(x => x.sid === s3.sid && x.t === 'loc'), 25000);
    adb('shell', 'input keyevent KEYCODE_HOME'); adb('shell', 'cmd', 'statusbar', 'expand-notifications'); await tap('Stop sharing');
    await until('the goodbye', () => got.some(x => x.sid === s3.sid && x.t === 'locStop'), 20000); await until('the service to end', () => !running(), 20000);
    console.log('ok   Stop on the notification works');

    const s4 = { ...share(60e3), ever: true }; view(link({ a: 'start', shares: [s4] })); shot('confirm-ever'); await tap('Share'); // until stopped: goes on past the time in the link
    await until('positions', () => got.some(x => x.sid === s4.sid && x.t === 'loc'), 25000); adb('shell', 'input keyevent KEYCODE_HOME'); await W(75000);
    const e = got.filter(x => x.sid === s4.sid && x.t === 'loc'); assert.ok(e.at(-1).rx > s4.until + 5000, 'still going'); assert.ok(e.every(x => x.ever === true && Math.abs(x.until - x.rx - 8 * 3600e3) < 60e3), 'each one renews it');
    assert.ok(notes.some(n => n.loc && n.loc.sid === s4.sid && n.loc.ever === true)); adb('shell', 'cmd', 'statusbar', 'expand-notifications'); await W(2000); shot('notification-ever'); await tap('Stop sharing');
    await until('the goodbye', () => got.some(x => x.sid === s4.sid && x.t === 'locStop'), 20000); await until('the service to end', () => !running(), 20000);
    console.log('ok   until I stop: goes on by itself, and Stop ends it');

    // ---- the real page inside the app, handing a share over and stopping it
    adb('shell', 'input keyevent KEYCODE_HOME'); await W(1000); adb('shell', 'am', 'start', '-n', APP + '/.MainActivity');
    await W(5000); adb('forward', 'tcp:9333', 'localabstract:webview_devtools_remote_' + adb('shell', 'pidof', APP).trim());
    let tab; await until('Drop to open', () => { fetch('http://127.0.0.1:9333/json').then(r => r.json()).then(a => { tab = a.find(x => x.type === 'page' && x.url.startsWith('http://localhost:8772')) || tab; }, () => {}); return tab; }, 60000);
    await W(4000);
    const run = async (js, tapped = true) => { const w = new WebSocket(tab.webSocketDebuggerUrl); await new Promise((r, j) => { w.onopen = r; w.onerror = () => j(new Error('devtools')); });
      const out = await new Promise(r => { w.onmessage = m => { const d = JSON.parse(m.data); if (d.id === 1) r(d.result); }; w.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: { expression: `(async()=>{const W=ms=>new Promise(r=>setTimeout(r,ms));${js}})()`, awaitPromise: true, returnByValue: true, userGesture: tapped } })); });
      w.close(); if (out.exceptionDetails) throw new Error(JSON.stringify(out.exceptionDetails).slice(0, 500)); return out.result.value; };
    console.log('     ' + await run('return navigator.userAgent'));
    await run(`if (!__drop.me()) { delete window.PublicKeyCredential; document.getElementById('setupForm').requestSubmit(); } await W(500)`); await W(6000);
    shot('page'); const who = await run(`return { me: __drop.me() && { id: __drop.me().id, pub: __drop.me().pub }, app: localStorage.getItem('drop-locApp'), hash: location.hash }`);
    assert.ok(who.me, 'a user was made'); assert.ok(/"s":"[A-Za-z0-9_-]{32}"/.test(who.app || ''), 'the page knows the app is here: ' + JSON.stringify(who.app)); assert.equal(who.hash, '', 'and the secret is out of the address');
    console.log('ok   the app opens Drop, and the page knows it');
    const pub = b64u(await wc.subtle.exportKey('raw', b.publicKey)); page.id = who.me.id;
    const pk = await wc.subtle.importKey('raw', Buffer.from(who.me.pub, 'base64url'), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const k = { hk: await wc.subtle.importKey('raw', await wc.subtle.deriveBits({ name: 'ECDH', public: pk }, b.privateKey, 256), 'HKDF', false, ['deriveBits']), salt: new TextEncoder().encode([page.id, friend].sort().join('|')) };
    page.open = await wc.subtle.importKey('raw', await locKeyBits(k, page.id, friend), 'AES-GCM', false, ['decrypt']);
    const at = got.length;
    await run(`__drop.friends()['${friend}'] = { id: '${friend}', name: 'Asha', pub: '${pub}', confirmed: true, added: Date.now() }; dispatchEvent(new Event('online')); for (let i = 0; i < 40 && !document.querySelector('#friends .f-actions .loc'); i++) await W(500); document.querySelector('#friends .f-actions .loc').click(); await W(300)`);
    await run(`document.querySelector('#locSheet [data-loc-min="15"]').click(); await W(1500)`); await W(2500); shot('handover');
    await until('positions from the share the page started', () => got.slice(at).some(x => x.t === 'loc' && typeof x.lat === 'number'), 40000);
    console.log('ok   Share in the page starts the app\u2019s sharing, with no extra question');
    await run(`document.getElementById('locBannerStop').click(); await W(800)`);
    await until('the service to end', () => !running(), 25000); assert.ok(got.slice(at).some(x => x.t === 'locStop'));
    console.log('ok   Stop in the page stops it');
    const n4 = got.length;
    await run(`document.querySelector('#friends .f-actions .loc').click(); await W(300)`); await run(`document.querySelector('#locSheet [data-loc-min="15"]').click(); await W(1500)`);
    await until('positions again', () => got.slice(n4).some(x => x.t === 'loc'), 40000);
    adb('shell', 'cmd', 'statusbar', 'expand-notifications'); await tap('Stop sharing');
    await until('the goodbye', () => got.slice(n4).some(x => x.t === 'locStop'), 20000); await W(9000); shot('stopped');
    tab = (await (await fetch('http://127.0.0.1:9333/json')).json()).filter(x => x.type === 'page' && x.url.startsWith('http://localhost:8772'))[0]; assert.ok(tab, 'Drop is open again');
    assert.deepEqual(await run(`return [localStorage.getItem('drop-locOut'), document.getElementById('locBanner').hidden]`), ['[]', true]);
    console.log('ok   Stop on the notification while Drop is open: the page shows it stopped too');
  }
  console.log('\nall passed'); process.exit(0);
} catch (e) {
  console.log('FAILED:', e.message, '\nreceived:', got.length, JSON.stringify(got.slice(-3)), 'notes:', JSON.stringify(notes.slice(-2)));
  try { shot('failed'); } catch (x) {}
  if (droid) { console.log(adb('logcat', '-d', '-b', 'crash').slice(-5000)); console.log('TABS', await fetch('http://127.0.0.1:9333/json').then(r => r.text(), e => String(e))); console.log(adb('shell', 'dumpsys activity activities | grep -i "Hist \\|Resumed"')); console.log(adb('logcat', '-d', '-t', '300').split('\n').filter(l => /houseofchirag|chromium|cr_/i.test(l)).slice(-40).join('\n')); }
  else {
    const dir = process.env.HOME + '/Library/Logs/DiagnosticReports';
    for (const f of fs.existsSync(dir) ? fs.readdirSync(dir).filter(f => f.startsWith('Drop')) : []) console.log('CRASH', f, fs.readFileSync(dir + '/' + f, 'utf8').slice(0, 6000));
    console.log(sim('spawn', 'booted', 'log', 'show', '--last', '4m', '--style', 'compact', '--predicate', 'process == "Drop" OR (process == "locationd" AND eventMessage CONTAINS "houseofchirag")').split('\n').slice(-60).join('\n').slice(-9000));
  }
  process.exit(1);
} finally { clearInterval(walk); }
