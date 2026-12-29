// Checks the "a new version is ready" notice: the version numbers match, the server tells each device
// once, and only those that need it, and a tap leads to the update. Run: node tools/test-update.mjs
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os'; import path from 'node:path'; import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';

const read = f => readFileSync(new URL('../' + f, import.meta.url), 'utf8');
const sw = read('web/sw.js'), cache = Number(/const CACHE = 'phone-drop-v(\d+)'/.exec(sw)[1]);
assert.equal(Number(/const VERSION = (\d+)/.exec(read('web/drop.js'))[1]), cache, 'VERSION in drop.js must be the CACHE number in sw.js, or people are asked to update forever');
console.log('ok drop.js and sw.js are both v' + cache);

// ---- the server, with a pretend store and push service
const blobs = new Map(), sent = [], answer = {}; let served = 60;
globalThis.__t = {
  store: { get: async k => blobs.has(k) ? JSON.parse(blobs.get(k)) : null, setJSON: async (k, v) => { blobs.set(k, JSON.stringify(v)); }, delete: async k => { blobs.delete(k); }, list: async ({ prefix }) => ({ blobs: [...blobs.keys()].filter(k => k.startsWith(prefix)).map(key => ({ key })) }) },
  push: { setVapidDetails() {}, sendNotification: async (sub, p) => { const c = answer[sub.endpoint]; if (c) throw Object.assign(new Error('no'), { statusCode: c }); sent.push([sub.endpoint.split('/').pop(), JSON.parse(p)]); } },
};
const dir = mkdtempSync(path.join(tmpdir(), 'drop-update-'));
for (const f of ['ping', 'updates', 'update-notice']) writeFileSync(path.join(dir, f + '.mjs'), read(`netlify/functions/${f}.mjs`)
  .replace(/import \{ getStore \}[^;]*;/, 'const getStore = () => globalThis.__t.store;').replace(/import webpush[^;]*;/, 'const webpush = globalThis.__t.push;'));
const load = f => import(pathToFileURL(path.join(dir, f + '.mjs')));
Object.assign(process.env, { VAPID_PUBLIC_KEY: 'x', VAPID_PRIVATE_KEY: 'y', URL: 'https://drop.example' });
const log = console.log; const quiet = async f => { console.log = () => {}; try { return await f(); } finally { console.log = log; } };
const { default: api } = await load('updates'), { default: notice } = await load('update-notice'), { default: ping } = await load('ping');
rmSync(dir, { recursive: true, force: true });
globalThis.fetch = async u => { assert.equal(u, 'https://drop.example/sw.js'); return new Response(served ? `const CACHE = 'phone-drop-v${served}';` : 'down', { status: served ? 200 : 503 }); };
const sub = n => ({ endpoint: 'https://fcm.googleapis.com/fcm/send/' + n, keys: { p256dh: 'p', auth: 'a' } });
const join = async (s, v) => (await api(new Request('https://drop.example/api/updates', { method: 'POST', body: JSON.stringify({ sub: s, v }) }))).status;
const run = async () => { sent.length = 0; await quiet(notice); return sent.map(s => s[0]).sort().join(); };

assert.equal(await join(sub('old'), 59), 200); assert.equal(await join(sub('new'), 60), 200);
assert.equal(await join({ ...sub('x'), endpoint: 'https://evil.example/x' }, 59), 400); assert.equal(await join(sub('x'), 'a'), 400);
for (const [k, v] of blobs) assert.deepEqual(Object.keys(JSON.parse(v)).sort(), ['at', 'sub', 'v'], k); log('ok keeps an address, a version and a time, and nothing else');
assert.equal(await run(), 'old'); assert.deepEqual(sent[0][1], { t: 'drop', from: 'update', k: 'update' }); log('ok tells only the device on the old version');
assert.equal(await run(), ''); log('ok and only once');
served = 0; assert.equal(await run(), ''); served = 61; answer[sub('new').endpoint] = 410;
assert.equal(await run(), 'old'); assert.equal([...blobs.keys()].filter(k => k.startsWith('d/')).length, 1); log('ok forgets a device that turned notifications off');
await join(sub('flaky'), 61); answer[sub('flaky').endpoint] = 500; served = 62; assert.equal(await run(), 'old'); delete answer[sub('flaky').endpoint];
assert.equal(await run(), 'flaky'); assert.equal(await run(), ''); log('ok tries once more after a failure, without telling the others twice');
const k0 = [...blobs.keys()].find(k => k.startsWith('d/')); blobs.set(k0, JSON.stringify({ ...JSON.parse(blobs.get(k0)), at: Date.now() - 91 * 864e5 })); served = 63; await run(); assert.ok(!blobs.has(k0)); log('ok forgets a device after 90 days away');
await quiet(() => ping(new Request('https://drop.example/api/ping', { method: 'POST', body: JSON.stringify({ sub: sub('f'), from: 'abc', kind: 'update' }) }))); assert.equal(sent.at(-1)[1].k, 'files'); log('ok a friend can\'t send a pretend update notice');

// ---- the service worker: the words, and the tap
const on = {}, shown = [], did = []; let open = [];
const self = { addEventListener: (t, f) => { on[t] = f; }, registration: { showNotification: async (title, o) => { shown.push(o); } },
  clients: { matchAll: async () => open, openWindow: async u => { did.push('open ' + u); } } };
new Function('self', 'indexedDB', 'location', 'caches', sw)(self, { open() { throw 0; } }, { origin: 'https://drop.example' }, {});
const wait = async (t, e) => { let p; on[t]({ ...e, waitUntil: x => { p = x; } }); await p; };
await wait('push', { data: { json: () => ({ from: 'update', k: 'update' }) } });
assert.equal(shown[0].body, 'A new version of Drop is ready. Tap to update.'); assert.equal(shown[0].tag, 'drop-update');
const tap = () => wait('notificationclick', { notification: { close() {}, data: shown[0].data } });
await tap(); open = [{ postMessage: m => did.push(m.t), focus: async () => did.push('focus') }]; await tap(); assert.deepEqual(did, ['open /', 'update', 'focus']); log('ok a tap opens the new version, or asks in the Drop that is open');
