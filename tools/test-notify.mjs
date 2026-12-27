// Checks the notifications sent to a closed Drop: the words the service worker shows for each kind,
// that the server passes every kind on, and that the Android app says the same.
// Run: node tools/test-notify.mjs
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const read = f => readFileSync(new URL('../' + f, import.meta.url), 'utf8');
const on = {}, shown = [];
const self = { addEventListener: (t, f) => { on[t] = f; }, registration: { showNotification: async (title, o) => { shown.push({ title, ...o }); } } };
const indexedDB = { open: () => { // the friends list: Asha is abc
  const r = {}; queueMicrotask(() => { r.result = { transaction: () => ({ objectStore: () => ({ get: () => { const g = { result: { abc: { name: 'Asha' } } }; queueMicrotask(() => g.onsuccess()); return g; } }) }) }; r.onsuccess(); }); return r; } };
new Function('self', 'indexedDB', 'location', 'caches', read('web/sw.js'))(self, indexedDB, { origin: 'https://drop.example' }, {});
const push = async d => { let p; on.push({ data: { json: () => d }, waitUntil: x => { p = x; } }); await p; return shown.at(-1); };

const words = {
  files: 'Asha wants to send you 2 files. Tap to open Drop.',
  resume: "Asha's transfer with you is paused. Tap to open Drop and continue.",
  ready: 'Asha opened Drop and is ready for the 2 files you queued. Tap to send them now.',
  react: 'Asha reacted to the files you sent. Tap to see.',
  ask: 'Asha is asking you for some files. Tap to choose them.',
  loc: 'Asha is sharing their location with you. Tap to see it.',
};
const java = read('mobile/android/app/src/main/java/com/houseofchirag/drop/Push.java').replaceAll('\\u2019', "'");
const server = /k: \[([^\]]+)\]/.exec(read('netlify/functions/ping.mjs'))[1];
for (const [k, text] of Object.entries(words)) {
  assert.equal((await push({ from: 'abc', count: 2, k })).body, text);
  assert.ok(server.includes(`'${k}'`), 'the server passes on ' + k);
  assert.ok(java.includes(`case "${k}"`), 'the Android app knows ' + k);
  const end = text.slice(text.lastIndexOf('Tap to')); // the same words there
  assert.ok(java.split('\n').some(l => l.includes(`case "${k}"`) && l.includes(end)), 'the Android app says the same for ' + k);
  console.log('ok', k);
}
assert.equal((await push({ from: 'zzz', count: 1, k: 'files' })).body, 'A friend wants to send you 1 file. Tap to open Drop.'); console.log('ok someone not on the list');
assert.equal((await push({ from: 'abc', k: 'later' })).body, 'Asha has something for you. Tap to open Drop.'); console.log('ok a kind from the future');
assert.notEqual((await push({ from: 'abc', k: 'loc' })).tag, (await push({ from: 'abc', k: 'files' })).tag); console.log('ok a location leaves the files notification alone');
const src = read('web/drop.js');
for (const [, k] of src.matchAll(/\bping\([^;]*?, '(\w+)'\)/g)) assert.ok(words[k], 'drop.js sends a kind without words: ' + k);
console.log('ok every kind Drop sends has words');
const news = Number(/const NEWS = (\d+)/.exec(src)[1]);
assert.ok(news <= Number(/phone-drop-v(\d+)/.exec(read('web/sw.js'))[1])); assert.ok(read('web/index.html').includes('id="setNews"')); console.log("ok what's new");
