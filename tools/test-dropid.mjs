// Tests for Drop IDs (find someone who's online, and ask to be friends) in web/drop.js: several
// users, each running the app's own code with real keys, over a pretend relay that keeps nothing.
// Run: node tools/test-dropid.mjs
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const src = readFileSync(new URL('../web/drop.js', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const cut = (a, b) => { const i = src.indexOf(a), j = src.indexOf(b, i + a.length); assert.ok(i >= 0 && j > i, 'not found in drop.js: ' + a); return src.slice(i, j); };
const code = [
  cut('const enc = new TextEncoder()', 'const fmtSize'),
  cut('const sleep =', 'const el ='),
  cut('async function pairKeys', '// A fresh key for each transfer'),
  cut('// Encrypt a message for one friend and publish', '// The mailbox (/api/mailbox)'),
  cut('async function onRelay', 'setInterval(announce, 25000)'),
  cut('async function answerRequest', '// Friend requests to people nearby'),
  cut('// ================================================================ DROP ID', '// ---- the box in Add a friend'),
  cut('function parseInvite', 'async function useInvite'),
  cut('async function safetyCode', 'async function openFriend'),
].join('\n');

const subs = [], wire = [];                       // the relay: who listens, and everything it ever saw
const publish = (topic, payload) => { wire.push(topic + ' ' + payload); for (const s of [...subs]) if (s.topic === topic && s.u.up) setTimeout(() => s.u.hear(topic, new TextEncoder().encode(payload)), 1); };
async function user(name) {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubRaw = await crypto.subtle.exportKey('raw', kp.publicKey);
  const pub = Buffer.from(pubRaw).toString('base64url');
  const id = Buffer.from(await crypto.subtle.digest('SHA-256', pubRaw)).toString('base64url').slice(0, 16);
  const u = { up: true, toasts: [], saves: 0, saved: {}, notices: 0 };
  const page = { hidden: false }, prefs = {};
  const env = {
    me: { id, name, pub, priv: kp.privateKey }, document: page, prefs, publish, u,
    location: { origin: 'https://drop.example' }, subscribe: topic => subs.push({ topic, u }),
  };
  const api = new Function(...Object.keys(env), `"use strict";
    let friends = {}, invite = null, links = [], friendsSig = '', myPush = null;
    const keyCache = new Map(), seen = new Map(), seenMids = new Map(), nearby = new Map(), nearIgnored = new Set(), requests = new Map(), shares = new Map();
    const MAX_AGE = 5 * 60 * 1000, TOPIC = id => 'pr-drop/v1/' + id;
    const relayOn = () => u.up; const client = { publish, subscribe };
    const pref = (k, d) => (k in prefs ? prefs[k] : d), nearOn = () => false, liveLinks = () => [], liveShares = () => [];
    const addSheet = { open: false }, closeAdd = () => {}, buzz = () => {}, render = () => {}, toast = t => u.toasts.push(t), notice = () => { u.notices++; };
    const saveFriends = async () => { u.saves++; u.saved = JSON.parse(JSON.stringify(friends)); }, saveLinks = async () => {}, leavePushAddress = () => {}, validPush = () => null;
    const nameOf = f => f.nick || f.name, cleanName = s => String(s || '').trim().slice(0, 40), retryWaiting = () => {}, noteQueued = () => {}, locEnd = () => {};
    const idOf = async p => b64u(await crypto.subtle.digest('SHA-256', unb64u(p))).slice(0, 16);
    ${code.replace(/\brelayUp\b/g, 'relayOn()')}
    return { onRelay, onFind, findUser, askById, askAgain, announce, answerRequest, listenForFinds, dropIdOf, showId, parseDropId, seal,
      requests, idAsked, finders, get friends() { return friends; }, set friends(v) { friends = v; } };`)(...Object.values(env));
  Object.assign(u, { api, id, pub, name, page, prefs });
  u.hear = (topic, p) => (topic.startsWith('pr-drop/find/') ? api.onFind(p) : api.onRelay(p));
  subs.push({ topic: 'pr-drop/v1/' + id, u });
  await api.listenForFinds();
  u.code = await api.dropIdOf(pub);
  return u;
}
const wait = ms => new Promise(r => setTimeout(r, ms));
const isFriend = (a, b) => !!(a.api.friends[b.id] && a.api.friends[b.id].confirmed);
const tests = [];
const t = (name, fn) => tests.push({ name, fn });

t('an ID is 12 easy characters, always the same for one user, and read back however it is typed', async () => {
  const a = await user('A'), s = a.api.showId(a.code);
  assert.match(a.code, /^[0-9A-HJKMNP-TV-Z]{12}$/);
  assert.equal(await a.api.dropIdOf(a.pub), a.code);
  const p = a.api.parseDropId;
  for (const x of [s, a.code, s.toLowerCase(), ` ${s.replace(/-/g, ' ')} `, `Find me on Drop: ${s}. Bye`]) assert.equal(p(x), a.code, x);
  assert.equal(p('K7QM-4XT9-2BHO'), 'K7QM4XT92BH0');
  for (const x of ['', 'hello', 'K7QM-4XT9', 'https://drop.example/', 'K7QM-4XT9-2BHU']) assert.equal(p(x), null, x);
});
t('both online: found by name, asked, accepted, friends on both sides', async () => {
  const a = await user('Asha'), b = await user('Bela');
  const p = await a.api.findUser(b.code);
  assert.deepEqual([p.id, p.pub, p.name], [b.id, b.pub, 'Bela']);
  assert.equal(a.saves + b.saves + a.notices + b.notices, 0, 'a search saves nothing');
  await a.api.askById(p); await wait(60);
  assert.equal(b.api.requests.size, 1); assert.match(b.api.requests.get(a.id).code, /^\d{4}( \d{4}){5}$/);
  assert.equal(a.saves + b.saves + a.notices + b.notices, 0, 'a request saves nothing');
  assert.ok(!isFriend(a, b) && !isFriend(b, a));
  await b.api.answerRequest(b.api.requests.get(a.id), true); await wait(60);
  assert.ok(isFriend(a, b) && isFriend(b, a) && a.saved[b.id].confirmed && b.saved[a.id].confirmed);
  assert.equal(a.api.friends[b.id].pub, b.pub);
});
t('their Drop closed, off screen, or set to not be found: no user found', async () => {
  const [a, b, c, d] = await Promise.all(['A', 'B', 'C', 'D'].map(user));
  b.up = false; c.page.hidden = true; d.prefs.findable = false;
  const t0 = Date.now(), one = (x, y) => x.api.findUser(y.code);
  const [e, f, g] = await Promise.all([a, await user('A2'), await user('A3')].map((x, i) => one(x, [b, c, d][i])));
  assert.deepEqual([e, f, g], [null, null, null]); assert.ok(Date.now() - t0 < 9500);
});
t('nobody else can answer for an ID', async () => {
  const [a, b, x] = await Promise.all(['A', 'B', 'X'].map(user)); b.up = false;
  const spy = { up: true, hear: async (_, raw) => { const m = JSON.parse(new TextDecoder().decode(raw)); publish('pr-drop/v1/' + m.id, JSON.stringify(await x.api.seal({ id: m.id, pub: m.pub }, { t: 'found', q: m.q, name: 'B' }, true))); } };
  for (const s of subs.filter(s => s.u === b && s.topic.startsWith('pr-drop/find/'))) subs.push({ topic: s.topic, u: spy });
  assert.equal(await a.api.findUser(b.code), null);
});
t('declined: they are told, nobody is added, and asking again finds no one', async () => {
  const a = await user('A'), b = await user('B');
  await a.api.askById(await a.api.findUser(b.code)); await wait(60);
  await b.api.answerRequest(b.api.requests.get(a.id), false); await wait(60);
  assert.equal(a.api.idAsked.size, 0); assert.match(a.toasts.join(), /didn't add you/);
  assert.equal(await a.api.findUser(b.code), null);
  assert.ok(!isFriend(a, b) && !isFriend(b, a)); assert.equal(a.saves + b.saves, 0);
});
t('accepted while the asker was away for a moment: it still ends on both sides', async () => {
  const a = await user('A'), b = await user('B');
  await a.api.askById(await a.api.findUser(b.code)); await wait(60);
  a.up = false; await b.api.answerRequest(b.api.requests.get(a.id), true); await wait(60);
  assert.ok(isFriend(b, a) && !isFriend(a, b));
  a.up = true; a.api.announce(); await wait(80);
  assert.ok(isFriend(a, b));
});
t('one side lost the other: finding them again repairs it without a new request', async () => {
  const a = await user('A'), b = await user('B');
  b.api.friends = { [a.id]: { id: a.id, name: 'A', pub: a.pub, confirmed: true } };
  await a.api.askById(await a.api.findUser(b.code)); await wait(80);
  assert.ok(isFriend(a, b)); assert.equal(b.api.requests.size, 0);
});
t('both ask each other: friends straight away', async () => {
  const a = await user('A'), b = await user('B');
  const [p, q] = await Promise.all([a.api.findUser(b.code), b.api.findUser(a.code)]);
  await Promise.all([a.api.askById(p), b.api.askById(q)]); await wait(120);
  assert.ok(isFriend(a, b) && isFriend(b, a)); assert.equal(a.api.requests.size + b.api.requests.size, 0);
});
t('a request out of the blue, without finding them first, is ignored', async () => {
  const a = await user('A'), b = await user('B');
  await a.api.askById({ id: b.id, pub: b.pub, name: 'B' }); await wait(60);
  assert.equal(b.api.requests.size, 0);
});
t('works when they already know each other from nearby (a temporary contact)', async () => {
  const a = await user('A'), b = await user('B'), tmp = u => ({ [u.id]: { id: u.id, name: u.name, pub: u.pub, confirmed: true, temp: true, near: true } });
  a.api.friends = tmp(b); b.api.friends = tmp(a);
  await a.api.askById(await a.api.findUser(b.code)); await wait(60);
  assert.equal(b.api.requests.size, 1);
  await b.api.answerRequest(b.api.requests.get(a.id), true); await wait(60);
  for (const [x, y] of [[a, b], [b, a]]) assert.ok(isFriend(x, y) && !x.api.friends[y.id].temp);
});

const out = await Promise.allSettled(tests.map(x => x.fn()));
let bad = 0;
out.forEach((r, i) => { if (r.status === 'rejected') { bad++; console.log('FAIL', tests[i].name, '\n    ', r.reason && r.reason.stack); } else console.log('ok', tests[i].name); });
const names = /Asha|Bela/.test(wire.join('\n'));
console.log(names ? 'FAIL a name crossed the relay unencrypted' : 'ok no name crosses the relay unencrypted');
console.log(bad || names ? 'FAILED' : `${tests.length + 1} checks passed`);
process.exit(bad || names ? 1 : 0);
