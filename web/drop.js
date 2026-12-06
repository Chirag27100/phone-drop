// Drop: send photos, videos and files phone to phone (any iPhone, Android or laptop),
// end-to-end encrypted, at full quality.
//
// How it fits together
//  - Each device makes an ECDH P-256 key pair once. The private key can't be exported, even by
//    this page; it lives in IndexedDB. The device id is a hash of the public key.
//  - Friends are added by scanning a QR code: both sides keep each other's public key. From the
//    two key pairs each side derives the same secret (ECDH), so only these two devices can read
//    what they send each other.
//  - The public MQTT relay only carries small encrypted signalling messages (who is here, "I want
//    to send you 12 files", connection details). It can't read them or pretend to be a friend.
//  - Files go over a direct WebRTC link (DTLS-encrypted), and each 64 KB piece is also encrypted
//    with AES-256-GCM under a key only the two devices can derive. Each file is checked with
//    SHA-256 on arrival. Interrupted transfers resume where they stopped.
(() => {
'use strict';

const BROKER = 'wss://broker.emqx.io:8084/mqtt';
const ICE = [{ urls: 'stun:stun.l.google.com:19302' }, { urls: 'stun:stun.cloudflare.com:3478' }];
// Plus a relay (TURN) when the site has one set up (/api/turn): used only if a direct path fails
let iceCache = null;
async function iceServers() {
  if (iceCache && iceCache.until > Date.now()) return iceCache.list;
  let list = ICE;
  try {
    const r = await fetch('/api/turn', { cache: 'no-store' });
    const o = await r.json();
    if (Array.isArray(o.iceServers) && o.iceServers.length) list = [...ICE, ...o.iceServers];
  } catch (e) { /* no relay: direct only */ }
  iceCache = { list, until: Date.now() + 3600 * 1000 };
  return list;
}
const CHUNK = 60 * 1024;            // + 16 bytes of AES-GCM tag stays under Safari's 64 KB message limit
const HIGH_WATER = 4 * 1024 * 1024; // pause sending when this much is queued
const MAX_AGE = 5 * 60 * 1000;      // signalling messages older than this are ignored (replays)
const TOPIC = id => `pr-drop/v1/${id}`;

const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const rand = n => b64u(crypto.getRandomValues(new Uint8Array(n)));
const fmtSize = n => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(2)} GB`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const isAndroid = /Android/.test(navigator.userAgent);

// What a file really is, read from its first bytes (not its name), so you can check you're sending and
// receiving originals: an iPhone photo should say HEIC, an iPhone video HEVC (not JPEG or H.264 copies).
// Which of the video codec names appear in these bytes (a plain scan, no big strings in memory)
const CODEC_TAGS = ['hvc1', 'hev1', 'dvh1', 'dvhe', 'avc1', 'av01'];
function codecTags(b, found) {
  for (let i = 0; i + 3 < b.length; i++) {
    const c = b[i];
    if (c !== 104 && c !== 100 && c !== 97) continue; // 'h', 'd', 'a'
    const t = String.fromCharCode(c, b[i + 1], b[i + 2], b[i + 3]);
    if (CODEC_TAGS.includes(t)) found.add(t);
  }
}
async function sniff(file) {
  try {
    const head = new Uint8Array(await file.slice(0, 64).arrayBuffer());
    const ascii = (a, b) => String.fromCharCode(...head.slice(a, b));
    if (head[0] === 0xFF && head[1] === 0xD8 && head[2] === 0xFF) return 'JPEG photo';
    if (head[0] === 0x89 && ascii(1, 4) === 'PNG') return 'PNG image';
    if (ascii(0, 3) === 'GIF') return 'GIF';
    if (ascii(0, 4) === 'RIFF' && ascii(8, 12) === 'WEBP') return 'WebP image';
    if (ascii(0, 4) === '%PDF') return 'PDF';
    if (ascii(4, 8) === 'ftyp') { // HEIC/HEIF photos and MOV/MP4 videos share this layout
      const size = Math.min(64, (head[0] << 24 | head[1] << 16 | head[2] << 8 | head[3]) >>> 0);
      const brands = []; for (let o = 8; o + 4 <= size; o += 4) if (o !== 12) brands.push(ascii(o, o + 4));
      if (brands.some(b => ['heic', 'heix', 'heim', 'heis', 'hevc'].includes(b))) return 'HEIC photo';
      if (brands.includes('avif')) return 'AVIF photo';
      if (brands.includes('mif1') || brands.includes('msf1')) return 'HEIF photo';
      // A video: the codec name sits in the index, near the start or the end of the file. Read a
      // little of each (1 MB + 3 MB, one file at a time) and look for it in the raw bytes.
      const near = async (a, b) => new Uint8Array(await file.slice(a, b).arrayBuffer());
      const found = new Set();
      for (const bytes of [await near(0, 1048576), await near(Math.max(0, file.size - 3 * 1048576), file.size)]) codecTags(bytes, found);
      const codec = found.has('hvc1') || found.has('hev1') ? 'HEVC' : found.has('dvh1') || found.has('dvhe') ? 'HEVC (Dolby Vision)'
        : found.has('avc1') ? 'H.264' : found.has('av01') ? 'AV1' : '';
      const box = brands[0] === 'qt  ' ? 'MOV' : 'MP4';
      return codec ? `${codec} video (${box})` : `${box} video`;
    }
  } catch (e) {}
  const ext = (/\.([A-Za-z0-9]{1,6})$/.exec(file.name) || [])[1];
  return ext ? ext.toUpperCase() + ' file' : 'File';
}

// ---------------------------------------------------------------- storage (IndexedDB)
const idb = (() => {
  let dbp = null;
  const db = () => dbp || (dbp = new Promise((res, rej) => {
    const r = indexedDB.open('pr-drop', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  }));
  const tx = async (mode, fn) => { const d = await db(); return new Promise((res, rej) => {
    const t = d.transaction('kv', mode), s = t.objectStore('kv'), r = fn(s);
    t.oncomplete = () => res(r && r.result); t.onerror = () => rej(t.error);
  }); };
  return { get: k => tx('readonly', s => s.get(k)), set: (k, v) => tx('readwrite', s => s.put(v, k)), del: k => tx('readwrite', s => s.delete(k)) };
})();

// ---------------------------------------------------------------- identity and friends
let me = null;          // { id, name, pub (b64u raw), priv (CryptoKey, not extractable) }
let friends = {};       // id -> { id, name, pub, confirmed, added, nick?, emoji?, color? }
// This device's choices (kept on this device only)
const pref = (k, d) => { try { const v = localStorage.getItem('drop-' + k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } };
const setPref = (k, v) => { try { localStorage.setItem('drop-' + k, JSON.stringify(v)); } catch (e) {} };
// The name you gave a friend wins over the name they chose
const nameOf = f => (f && (f.nick || f.name)) || 'Someone';
const seen = new Map(); // id -> last time we heard from them (presence)
const keyCache = new Map();

async function loadMe() {
  me = await idb.get('me');
  friends = (await idb.get('friends')) || {};
  links = ((await idb.get('links')) || []).filter(l => !l.used && l.until > Date.now());
}
async function makeMe(name) {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const id = b64u(await crypto.subtle.digest('SHA-256', pub)).slice(0, 16);
  me = { id, name, pub: b64u(pub), priv: kp.privateKey };
  await idb.set('me', me);
}
const saveFriends = () => idb.set('friends', friends);
const cleanName = s => String(s || '').replace(/[\u0000-\u001f]/g, '').trim().slice(0, 40);
const idOf = async pubB64 => b64u(await crypto.subtle.digest('SHA-256', unb64u(pubB64))).slice(0, 16);

// The shared secret with one friend: ECDH, then HKDF into separate keys for each use
async function pairKeys(fid, pubB64) {
  const cached = keyCache.get(fid);
  if (cached && cached.pub === pubB64) return cached;
  const pub = await crypto.subtle.importKey('raw', unb64u(pubB64), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, me.priv, 256);
  const hk = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const salt = enc.encode([me.id, fid].sort().join('|'));
  const sig = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('pr-drop/signal/v1') },
    hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const k = { pub: pubB64, hk, salt, sig };
  keyCache.set(fid, k);
  return k;
}
// A fresh key for each transfer (so piece numbers can serve as nonces)
async function fileKey(fid, pubB64, xid) {
  const k = await pairKeys(fid, pubB64);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode(xid), info: enc.encode('pr-drop/file/v1|' + [...k.salt].join(',')) },
    k.hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// ---------------------------------------------------------------- relay (signalling only)
let client = null, relayUp = false;
const seenMids = new Map();

function connectRelay() {
  client = mqttLite.connect(BROKER, { clientId: 'pr-drop-' + rand(6), keepalive: 30, reconnectPeriod: 2000, connectTimeout: 10000 });
  client.on('connect', () => {
    relayUp = true;
    client.subscribe(TOPIC(me.id));
    announce(); render();
  });
  client.on('close', () => { relayUp = false; render(); });
  client.on('offline', () => { relayUp = false; render(); });
  client.on('message', (topic, payload) => onRelay(payload).catch(() => {}));
}

// Encrypt a message for one friend and publish it to their inbox
async function signal(f, msg, withPub = false) {
  if (!relayUp) return false;
  client.publish(TOPIC(f.id), JSON.stringify(await seal(f, msg, withPub)));
  return true;
}
// Encrypt a message so only friend f can read it (and knows it came from us)
async function seal(f, msg, withPub = false) {
  const k = await pairKeys(f.id, f.pub);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  if (['here', 'hereAck', 'welcome'].includes(msg.t)) msg = { ...msg, push: myPush }; // so they can ping us later
  const body = enc.encode(JSON.stringify({ ...msg, ts: Date.now(), mid: rand(9) }));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(`${me.id}>${f.id}`) }, k.sig, body);
  const env = { v: 1, f: me.id, n: b64u(iv), c: b64u(ct) };
  if (withPub) env.k = me.pub;
  return env;
}
// The mailbox (/api/mailbox): leave our push address (or "none") for each friend, encrypted for
// them alone, so they can ping us even if their Drop was closed when we turned notifications on.
let leftFor = '';
async function leavePushAddress(force = false) {
  if (!me) return;
  const fs = Object.values(friends).filter(f => f.confirmed);
  const sig = JSON.stringify([myPush, fs.map(f => f.id).sort()]);
  if (!force && sig === leftFor) return;
  leftFor = sig;
  for (const f of fs) {
    try {
      const env = await seal(f, { t: 'pushaddr', push: myPush });
      await fetch('/api/mailbox', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ to: f.id, from: me.id, env }) });
    } catch (e) { leftFor = ''; } // try again next time
  }
}
// Collect what friends left for us (their push addresses)
async function collectMailbox() {
  if (!me) return;
  try {
    const r = await fetch('/api/mailbox?to=' + encodeURIComponent(me.id), { cache: 'no-store' });
    const { items } = await r.json();
    for (const env of items || []) await onRelay(enc.encode(JSON.stringify(env))).catch(() => {});
  } catch (e) { /* offline, or an older site without the mailbox */ }
}
setInterval(() => { if (!document.hidden) collectMailbox(); }, 5 * 60 * 1000);

async function onRelay(payload) {
  let env;
  try { env = JSON.parse(dec.decode(payload)); } catch (e) { return; }
  if (!env || env.v !== 1 || typeof env.f !== 'string' || typeof env.c !== 'string') return;
  let f = friends[env.f];
  let pub = f && f.pub;
  if (!f) {
    // Only a "hello" from someone with our code (on screen now) or a link we shared may come from a stranger
    if ((!invite && !liveLinks().length) || typeof env.k !== 'string' || (await idOf(env.k)) !== env.f) return;
    pub = env.k;
  }
  let msg;
  try {
    const k = await pairKeys(env.f, pub);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(env.n), additionalData: enc.encode(`${env.f}>${me.id}`) }, k.sig, unb64u(env.c));
    msg = JSON.parse(dec.decode(pt));
  } catch (e) { return; } // not for us, or tampered with
  const stored = msg.t === 'pushaddr'; // left on the relay earlier: may be days old, that's fine
  if ((!stored && Math.abs(Date.now() - msg.ts) > MAX_AGE) || seenMids.has(msg.mid)) return;
  seenMids.set(msg.mid, Date.now());
  if (seenMids.size > 2000) for (const [m, t] of seenMids) if (Date.now() - t > MAX_AGE) seenMids.delete(m);

  if (!f) { // a stranger: must be a valid hello for the code on screen, or for a link we shared
    if (msg.t !== 'hello') return;
    const link = liveLinks().find(l => l.token === msg.token);
    if (link) { // from a shared link: ask before adding (the link may have been forwarded)
      if (!requests.has(env.f)) { requests.set(env.f, { id: env.f, name: cleanName(msg.name) || 'Someone', pub, token: link.token }); buzz(); render(); }
      return;
    }
    if (!invite || msg.token !== invite.token || Date.now() > invite.until) return;
    f = friends[env.f] = { id: env.f, name: cleanName(msg.name) || 'Friend', pub, confirmed: true, added: Date.now() };
    await saveFriends();
    await signal(f, { t: 'welcome', name: me.name });
    leavePushAddress();
    seen.set(f.id, Date.now());
    toast(`${f.name} added as a friend.`);
    closeAdd(); render();
    return;
  }
  if (!stored) seen.set(f.id, Date.now()); // a stored address says nothing about them being online now
  if (msg.name && cleanName(msg.name) && cleanName(msg.name) !== f.name) { f.name = cleanName(msg.name); saveFriends(); }
  if ('push' in msg && (msg.ts || 0) >= (f.pushAt || 0)) { // their push address (or null: notifications off), newest wins
    const p = validPush(msg.push);
    f.pushAt = msg.ts || Date.now();
    if (JSON.stringify(p) !== JSON.stringify(f.push || null)) { if (p) f.push = p; else delete f.push; saveFriends(); render(); }
  }
  if (stored) return;
  switch (msg.t) {
    case 'hello': // a friend we already have scanned our code again (they may have lost us)
      if (invite && msg.token === invite.token) closeAdd();
      if (!f.confirmed) { f.confirmed = true; await saveFriends(); }
      await signal(f, { t: 'welcome', name: me.name });
      break;
    case 'welcome':
      if (!f.confirmed) { f.confirmed = true; delete f.hello; await saveFriends(); toast(`${f.name} added as a friend.`); leavePushAddress(); }
      break;
    case 'here': signal(f, { t: 'hereAck', name: me.name }); retryWaiting(f.id); break;
    case 'hereAck': retryWaiting(f.id); break;
    case 'bye':
      delete friends[f.id]; await saveFriends(); toast(`${f.name} removed you as a friend.`); break;
    case 'offer': onOffer(f, msg); break;
    case 'answer': onAnswer(f, msg); break;
    case 'delivered': { const x = xfers.get(msg.xid); if (x && x.dir === 'out' && x.state !== 'done') { closePc(x); setState(x, 'done', 'Delivered and checked.'); } break; }
    case 'decline': { const x = xfers.get(msg.xid); if (x && x.dir === 'out') { setState(x, 'declined'); closePc(x); } break; }
    case 'cancel': { const x = xfers.get(msg.xid); if (x) { setState(x, 'cancelled'); closePc(x); dropFiles(x); } break; }
  }
  render();
}

// Presence: tell friends we're here (they answer), and again every 25 s while open
function announce() {
  if (!relayUp || document.hidden) return;
  for (const f of Object.values(friends)) {
    if (!f.confirmed && f.hello) { // we used their code or link: ask again until they accept
      if (f.hello.until > Date.now()) signal(f, { t: 'hello', token: f.hello.token, name: me.name }, true);
      continue;
    }
    signal(f, { t: 'here', name: me.name });
  }
}
setInterval(announce, 25000);
const online = id => Date.now() - (seen.get(id) || 0) < 60000;

// ---------------------------------------------------------------- adding friends (QR)
let invite = null; // { token, until } while our code is on screen: whoever scans it is added straight away
let links = [];     // shared links: { token, until, used }. Each works once, for 24 hours, and asks us first
const requests = new Map(); // id -> { id, name, pub, token }: people who used a link, waiting for our yes
const LINK_LIFE = 24 * 60 * 60 * 1000;
const liveLinks = () => links.filter(l => !l.used && l.until > Date.now());
const saveLinks = () => idb.set('links', links.filter(l => l.until > Date.now()));
const inviteUrl = (token = invite.token, until) => `${location.origin}/#add=` +
  b64u(enc.encode(JSON.stringify({ i: me.id, p: me.pub, n: me.name, t: token, ...(until ? { e: until } : {}) })));
async function newLink() {
  const l = { token: rand(12), until: Date.now() + LINK_LIFE, used: false };
  links.push(l);
  await saveLinks();
  return inviteUrl(l.token, l.until);
}
async function answerRequest(r, yes) {
  requests.delete(r.id);
  const l = links.find(x => x.token === r.token);
  if (l) l.used = true; // a link adds one friend at most
  for (const [id, o] of requests) if (o.token === r.token) requests.delete(id);
  await saveLinks();
  if (yes) {
    const f = friends[r.id] = { id: r.id, name: r.name, pub: r.pub, confirmed: true, added: Date.now() };
    await saveFriends();
    await signal(f, { t: 'welcome', name: me.name });
    seen.set(f.id, Date.now());
    toast(`${f.name} added as a friend.`);
    leavePushAddress();
  }
  render();
}

function parseInvite(text) {
  const m = /#add=([A-Za-z0-9_-]+)/.exec(String(text || ''));
  if (!m) return null;
  try {
    const o = JSON.parse(dec.decode(unb64u(m[1])));
    if (typeof o.i === 'string' && typeof o.p === 'string' && typeof o.t === 'string') return o;
  } catch (e) {}
  return null;
}

async function useInvite(o) {
  if (o.i === me.id) { toast("That's this phone's own code."); return; }
  if ((await idOf(o.p)) !== o.i) { toast("That code isn't valid."); return; }
  if (friends[o.i] && friends[o.i].confirmed) { toast(`${friends[o.i].name} is already a friend.`); return; }
  const isLink = typeof o.e === 'number';
  if (isLink && o.e < Date.now()) { toast('That link has expired. Ask for a new one.'); return; }
  // Keep asking until they accept: a live code is good for 10 minutes, a shared link until it expires
  const f = friends[o.i] = { id: o.i, name: cleanName(o.n) || 'Friend', pub: o.p, confirmed: false, added: Date.now(),
    hello: { token: o.t, until: isLink ? o.e : Date.now() + 10 * 60 * 1000, link: isLink } };
  await saveFriends();
  render();
  toast(isLink ? `Request sent to ${f.name}. You'll be added when they open Drop and accept.` : `Adding ${f.name}…`);
  for (let i = 0; i < 20 && !relayUp; i++) await sleep(250);
  await signal(f, { t: 'hello', token: o.t, name: me.name }, true);
  if (!isLink) setTimeout(() => {
    if (friends[o.i] && !friends[o.i].confirmed) toast(`${f.name}'s phone didn't answer. Ask them to keep their code on screen, then scan it again.`);
  }, 15000);
}

// ---------------------------------------------------------------- transfers
const xfers = new Map(); // xid -> transfer
let wakeLock = null;
async function keepAwake() {
  const busy = [...xfers.values()].some(x => ['connecting', 'sending', 'receiving'].includes(x.state));
  try {
    if (busy && !wakeLock && 'wakeLock' in navigator) { wakeLock = await navigator.wakeLock.request('screen'); wakeLock.addEventListener('release', () => { wakeLock = null; }); }
    else if (!busy && wakeLock) { await wakeLock.release(); wakeLock = null; }
  } catch (e) { /* not allowed right now */ }
}
function setState(x, s, note = '') {
  x.state = s; x.note = note;
  if (['done', 'failed', 'declined', 'cancelled'].includes(s) && !x.logged) { x.logged = true; logHistory(x).catch(() => {}); }
  render(); keepAwake();
}
// Transfer history: who, what, how big, when. Only the record, never the files.
async function logHistory(x) {
  const list = (await idb.get('history')) || [];
  list.push({ dir: x.dir, fid: x.fid, who: nameOf(friends[x.fid]) || x.fromName || 'Someone', n: x.meta.length,
    first: (x.meta[0] || {}).name || '', total: x.total, state: x.state, at: Date.now() });
  await idb.set('history', list.slice(-300));
  if (tab === 'history') renderHistory();
}
function closePc(x) { try { x.ch && x.ch.close(); } catch (e) {} try { x.pc && x.pc.close(); } catch (e) {} x.pc = x.ch = null; }
const nonce = (fi, ci) => { const b = new Uint8Array(12), v = new DataView(b.buffer); v.setUint32(0, fi); v.setUint32(4, Math.floor(ci / 2 ** 32)); v.setUint32(8, ci >>> 0); return b; };
const aad = (xid, fi, ci, n) => enc.encode(`${xid}|${fi}|${ci}|${n}`);
const chunksOf = size => Math.max(1, Math.ceil(size / CHUNK));

async function gather(pc) {
  if (pc.iceGatheringState === 'complete') return;
  await new Promise(res => {
    const t = setTimeout(res, 3000); // enough candidates by then; don't wait for slow ones
    pc.addEventListener('icegatheringstatechange', () => { if (pc.iceGatheringState === 'complete') { clearTimeout(t); res(); } });
  });
}
function watchPc(x, pc) {
  pc.addEventListener('connectionstatechange', () => {
    if (x.pc !== pc) return;
    if (pc.connectionState === 'failed') lost(x, "Couldn't connect directly. Same Wi-Fi or Personal Hotspot works best.");
  });
}
function lost(x, why) {
  if (['done', 'declined', 'cancelled', 'failed'].includes(x.state)) return;
  closePc(x);
  setState(x, 'lost', why || 'Connection lost.');
  if (x.dir === 'out' && !x.retryTimer) x.retryTimer = setTimeout(() => { x.retryTimer = null; if (x.state === 'lost') sendOffer(x); }, 3000);
  // Still not back after a few seconds, and we're on screen: they probably left Drop. Nudge them.
  setTimeout(() => {
    if (!document.hidden && ['lost', 'connecting', 'waiting'].includes(x.state) && !x.resumePinged) nudgeBack(x);
  }, 8000);
}
async function nudgeBack(x) {
  const f = friends[x.fid];
  if (!f || !f.push) return;
  x.resumePinged = true;
  const r = await ping(f.push, me.id, x.meta.length, 'resume');
  if (r.ok && ['lost', 'connecting', 'waiting'].includes(x.state)) setState(x, x.state, `Paused: ${nameOf(f)} left Drop. They got a notification to come back.`);
}
// Leaving Drop mid-transfer: phones pause web pages, so say so where it'll be seen
async function notifyPaused() {
  const busy = [...xfers.values()].filter(x => ['connecting', 'sending', 'receiving'].includes(x.state));
  if (!busy.length || !('Notification' in window) || Notification.permission !== 'granted') return;
  const x = busy[0], who = nameOf(friends[x.fid]);
  try {
    const reg = navigator.serviceWorker && await navigator.serviceWorker.getRegistration();
    const opts = { body: `${x.dir === 'out' ? 'Sending to' : 'Receiving from'} ${who} is paused while Drop is in the background. Tap to continue.`,
      tag: 'drop-paused', renotify: true, icon: '/icons/icon-192.png', badge: '/icons/favicon-32.png', data: { url: '/' } };
    if (reg) await reg.showNotification('Transfer paused', opts); else new Notification('Transfer paused', opts);
  } catch (e) {}
}

// ---- sending
async function startSend(f, fileList) {
  try {
    const files = [...fileList];
    if (!files.length) return;
    // Appear and ask straight away; the formats are filled in afterwards (the receiver checks its own copy too)
    const x = { xid: rand(12), dir: 'out', fid: f.id, files, meta: files.map(fl => ({ name: fl.name, size: fl.size, type: fl.type, fmt: '',
      ...(fl.webkitRelativePath || fl.dropPath ? { path: String(fl.webkitRelativePath || fl.dropPath).slice(0, 400) } : {}) })),
      total: files.reduce((a, fl) => a + fl.size, 0), done: 0, chain: files.map(() => new Map()), at: Date.now(), speed: 0 };
    xfers.set(x.xid, x);
    showTab('xfers'); // watch it go
    render();
    sendOffer(x);
    for (let i = 0; i < files.length; i++) { // one file at a time, so a stack of videos never piles up in memory
      x.meta[i].fmt = await sniff(files[i]);
      if (i % 4 === 3 || i === files.length - 1) { refreshCard(x); }
    }
  } catch (e) {
    toast("Couldn't start sending: " + (e && e.message || e));
  }
}
// Redraw one transfer's card (its file list changed, not its state)
function refreshCard(x) { const c = cards.get(x.xid); if (c) { c.key = ''; render(); } }
async function sendOffer(x) {
  const f = friends[x.fid];
  if (!f) return setState(x, 'failed', 'No longer a friend.');
  closePc(x);
  setState(x, 'connecting', `Asking ${nameOf(f)}…`);
  const pc = x.pc = new RTCPeerConnection({ iceServers: await iceServers() });
  watchPc(x, pc);
  const ch = x.ch = pc.createDataChannel('drop', { ordered: true });
  ch.binaryType = 'arraybuffer';
  ch.bufferedAmountLowThreshold = HIGH_WATER / 4;
  ch.onopen = () => { if (x.ch === ch) pump(x, ch).catch(err => lost(x, 'Sending stopped: ' + err.message)); };
  ch.onclose = () => { if (x.ch === ch && x.state !== 'done') lost(x); };
  ch.onmessage = e => { if (typeof e.data === 'string') { const m = JSON.parse(e.data); if (m.t === 'ok') { setState(x, 'done', 'Delivered and checked.'); setTimeout(() => closePc(x), 1500); } if (m.t === 'bad') { setState(x, 'failed', m.why || 'The other phone rejected a piece.'); closePc(x); } } };
  await pc.setLocalDescription(await pc.createOffer());
  await gather(pc);
  if (x.pc !== pc) return;
  const sent = await signal(f, { t: 'offer', xid: x.xid, sdp: pc.localDescription.sdp, files: x.meta, total: x.total, name: me.name });
  if (!sent) return lost(x, 'Not connected to the internet.');
  x.askedAt = Date.now();
  if (!online(f.id) && !x.pinged) pingFor(x); // their Drop isn't open: ping now, don't wait
  setTimeout(() => {
    if (x.pc !== pc || x.state !== 'connecting' || x.answered) return;
    setState(x, 'waiting', x.pingNote || `Waiting for ${nameOf(f)} to open Drop…`);
    if (!x.pinged) pingFor(x);
  }, online(f.id) ? 30000 : 6000);
}
// Notify a friend whose Drop is closed, and say on the transfer what happened
async function pingFor(x) {
  const f = friends[x.fid];
  if (!f) return;
  x.pinged = true;
  if (x.resumePinged) return; // they already got 'your transfer is paused'
  if (!f.push) {
    x.pingNote = `${nameOf(f)} can't be pinged yet: they need to turn on notifications in Drop's Settings. Waiting for them to open Drop…`;
  } else {
    const r = await ping(f.push, me.id, x.meta.length);
    if (r.gone) { delete f.push; saveFriends(); }
    x.pingNote = r.ok ? `${nameOf(f)} got a notification. Keep Drop open until they accept.`
      : r.gone ? `${nameOf(f)}'s phone stopped accepting notifications. They should turn them on again in Settings.`
      : `Couldn't notify ${nameOf(f)}${r.status ? ` (push service said ${r.status})` : ''}. Waiting for them to open Drop…`;
  }
  if (['connecting', 'waiting'].includes(x.state)) setState(x, x.state, x.pingNote);
  render();
}
function retryWaiting(fid) { // a friend came online: re-ask for anything waiting on them
  for (const x of xfers.values()) if (x.dir === 'out' && x.fid === fid && (x.state === 'waiting' || x.state === 'lost')) sendOffer(x);
}
async function onAnswer(f, m) {
  const x = xfers.get(m.xid);
  if (!x || x.dir !== 'out' || x.fid !== f.id || !x.pc) return;
  x.answered = true;
  x.resume = Array.isArray(m.resume) ? m.resume.map(n => Math.max(0, n | 0)) : [0, 0];
  try { await x.pc.setRemoteDescription({ type: 'answer', sdp: m.sdp }); } catch (e) { return; }
  setState(x, 'connecting', 'Connecting directly…');
}
async function drained(ch) {
  if (ch.bufferedAmount <= HIGH_WATER) return;
  await new Promise(res => { const t = setInterval(() => { if (ch.readyState !== 'open' || ch.bufferedAmount <= ch.bufferedAmountLowThreshold) { clearInterval(t); res(); } }, 50); });
}
async function pump(x, ch) {
  const f = friends[x.fid];
  const key = await fileKey(f.id, f.pub, x.xid);
  let [fi0, ci0] = x.resume || [0, 0];
  setState(x, 'sending');
  x.done = x.meta.slice(0, fi0).reduce((a, m) => a + m.size, 0) + Math.min(ci0 * CHUNK, (x.meta[fi0] || { size: 0 }).size);
  let tick = { t: performance.now(), b: x.done };
  for (let fi = fi0; fi < x.files.length; fi++) {
    const file = x.files[fi], n = chunksOf(file.size);
    const start = fi === fi0 ? ci0 : 0;
    let state = await chainAt(x, fi, start);
    ch.send(JSON.stringify({ t: 'file', fi, n, from: start }));
    for (let ci = start; ci < n; ci++) {
      if (ch.readyState !== 'open' || x.ch !== ch) return;
      const plain = await file.slice(ci * CHUNK, Math.min(file.size, (ci + 1) * CHUNK)).arrayBuffer();
      remember(x.chain[fi], ci, state);
      state = await chainStep(state, plain);
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce(fi, ci), additionalData: aad(x.xid, fi, ci, n) }, key, plain);
      await drained(ch);
      if (ch.readyState !== 'open' || x.ch !== ch) return;
      ch.send(ct);
      x.done += plain.byteLength;
      const now = performance.now();
      if (now - tick.t > 700) { x.speed = (x.done - tick.b) / ((now - tick.t) / 1000); tick = { t: now, b: x.done }; render(); }
    }
    ch.send(JSON.stringify({ t: 'end', fi, root: b64u(state) }));
  }
  ch.send(JSON.stringify({ t: 'fin' }));
  setState(x, 'sending', 'Finishing…');
}
// Each file's check is a running SHA-256 chain: state = SHA-256(state + SHA-256(piece)), starting
// from 32 zero bytes. It uses the same tiny memory for a 10 KB photo and a 100 GB video.
const CHAIN0 = new Uint8Array(32);
async function chainStep(state, plain) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', plain));
  const both = new Uint8Array(64); both.set(state); both.set(d, 32);
  return new Uint8Array(await crypto.subtle.digest('SHA-256', both));
}
// The sender remembers the chain before each recent piece, so it can pick up where a dropped
// link stopped (pieces in flight are sent again); older ones are recomputed from the file.
const KEEP_STATES = 4096;
function remember(map, ci, state) {
  map.set(ci, state);
  if (map.size > KEEP_STATES) map.delete(map.keys().next().value);
}
async function chainAt(x, fi, ci) {
  if (ci === 0) return CHAIN0;
  const known = x.chain[fi].get(ci);
  if (known) return known;
  const file = x.files[fi];
  let state = CHAIN0;
  for (let i = 0; i < ci; i++) state = await chainStep(state, await file.slice(i * CHUNK, Math.min(file.size, (i + 1) * CHUNK)).arrayBuffer());
  return state;
}

// ---- receiving
function onOffer(f, m) {
  if (typeof m.xid !== 'string' || typeof m.sdp !== 'string' || !Array.isArray(m.files)) return;
  let x = xfers.get(m.xid);
  if (x && x.dir === 'in' && x.fid === f.id) { // the sender is resuming after a dropped link
    if (x.state === 'done') { signal(f, { t: 'delivered', xid: x.xid }); return; }
    if (x.state === 'asked') { x.sdp = m.sdp; return; }
    return accept(x, m.sdp);
  }
  if (x) return;
  const meta = m.files.slice(0, 5000).map(o => ({ name: cleanFile(o.name), size: Math.max(0, Number(o.size) || 0), type: String(o.type || '').slice(0, 100),
    fmt: String(o.fmt || '').slice(0, 40), ...(typeof o.path === 'string' && o.path ? { path: cleanPath(o.path) } : {}) }));
  x = { xid: m.xid, dir: 'in', fid: f.id, meta, total: meta.reduce((a, o) => a + o.size, 0), done: 0, sdp: m.sdp,
    got: meta.map(() => ({ ci: 0, state: CHAIN0, ok: null })), fi: 0, at: Date.now(), speed: 0 };
  xfers.set(x.xid, x);
  setState(x, 'asked');
  buzz();
  // Will it fit? The browser only lets a site use part of the phone's free space.
  if (navigator.storage && navigator.storage.estimate) navigator.storage.estimate().then(e => {
    const free = (e.quota || 0) - (e.usage || 0);
    if (e.quota && free < x.total * 1.05 && x.state === 'asked')
      setState(x, 'asked', `Needs ${fmtSize(x.total)}; this browser lets Drop use about ${fmtSize(Math.max(0, free))} here. Free up space first, or ask for fewer files.`);
  }).catch(() => {});
}
// A folder path from the sender: each part cleaned, no "..", at most 8 levels
const cleanPath = s => String(s).split(/[\\/]+/).filter(p => p && p !== '.' && p !== '..').slice(-9).map(cleanFile).join('/');
const cleanFile = s => (String(s || 'file').replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').trim() || 'file').slice(0, 180);
function decline(x) {
  const f = friends[x.fid];
  if (f) signal(f, { t: 'decline', xid: x.xid });
  setState(x, 'declined');
}
async function accept(x, sdp) {
  askPersist();
  const f = friends[x.fid];
  if (!f) return;
  closePc(x);
  setState(x, 'connecting', 'Connecting directly…');
  const key = x.key || (x.key = await fileKey(f.id, f.pub, x.xid));
  const pc = x.pc = new RTCPeerConnection({ iceServers: await iceServers() });
  watchPc(x, pc);
  pc.ondatachannel = e => {
    const ch = x.ch = e.channel;
    ch.binaryType = 'arraybuffer';
    let q = Promise.resolve(), cur = null; // pieces are handled strictly in order
    const fail = why => { try { ch.send(JSON.stringify({ t: 'bad', why })); } catch (err) {} setState(x, 'failed', why); closePc(x); };
    ch.onopen = () => setState(x, 'receiving');
    ch.onclose = () => { if (x.ch === ch && x.state !== 'done') lost(x, 'Connection lost. It continues when the sender reconnects.'); };
    let tick = { t: performance.now(), b: x.done };
    ch.onmessage = e => { q = q.then(async () => {
      if (x.ch !== ch || x.state === 'failed') return;
      if (typeof e.data === 'string') {
        const m = JSON.parse(e.data);
        if (m.t === 'file') {
          const g = x.got[m.fi];
          if (!g || m.from !== g.ci) return fail('Pieces arrived out of order.');
          cur = { fi: m.fi, n: m.n };
          if (g.ok) return; // already complete (re-announced after a resume)
          x.fi = m.fi;
          await store.open(x.xid + '-' + m.fi, g.ci > 0);
        } else if (m.t === 'end') {
          const g = x.got[m.fi];
          if (!g || g.ok) return;
          await store.close(x.xid + '-' + m.fi);
          g.ok = g.ci === cur.n && b64u(g.state) === m.root;
          if (!g.ok) return fail(`${x.meta[m.fi].name} failed its SHA-256 check. If the other phone hasn't reopened Drop since an update, both should reopen it.`);
        } else if (m.t === 'fin') {
          if (x.got.some(g => !g.ok)) return fail('Some files are missing.');
          ch.send(JSON.stringify({ t: 'ok' }));
          // What actually arrived (read from our own copy, not what the sender said)
          try { const got = await filesOf(x); for (let i = 0; i < got.length; i++) x.meta[i].fmt = await sniff(got[i]); } catch (err) {}
          setState(x, 'done', 'Received and checked.');
          rememberReceived(x).catch(() => {});
          if (pref('autoSave', false) && !isIOS) { // straight into Downloads / Gallery, no tap needed
            await sleep(500);
            await saveAll(x, false, true);
          }
          buzz();
          setTimeout(() => closePc(x), 1500);
        }
        return;
      }
      if (!cur) return fail('A piece arrived without its file.');
      const g = x.got[cur.fi];
      let plain;
      try {
        plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce(cur.fi, g.ci), additionalData: aad(x.xid, cur.fi, g.ci, cur.n) }, key, e.data);
      } catch (err) { return fail('A piece failed its security check, so the transfer stopped.'); }
      // Hash and count before handing the piece to the storage worker (that moves its memory away)
      const len = plain.byteLength;
      const next = await chainStep(g.state, plain);
      await store.write(x.xid + '-' + cur.fi, g.ci * CHUNK, plain);
      g.state = next;
      g.ci++;
      x.done += len;
      const now = performance.now();
      if (now - tick.t > 700) { x.speed = (x.done - tick.b) / ((now - tick.t) / 1000); tick = { t: now, b: x.done }; render(); }
    }).catch(err => fail(/quota|space/i.test(`${err.name} ${err.message}`)
      ? "This phone ran out of space for Drop (the browser's storage limit). Free up space and try again."
      : 'Saving failed: ' + err.message)); };
  };
  try { await pc.setRemoteDescription({ type: 'offer', sdp }); } catch (e) { return setState(x, 'failed', 'Could not read the connection details.'); }
  await pc.setLocalDescription(await pc.createAnswer());
  await gather(pc);
  if (x.pc !== pc) return;
  await signal(f, { t: 'answer', xid: x.xid, sdp: pc.localDescription.sdp, resume: [x.fi, (x.got[x.fi] || { ci: 0 }).ci] });
}

// ---- where received files are kept until saved: the browser's private storage
const store = (() => {
  let w = null, n = 0, ok = null;
  const pending = new Map();
  const call = (op, args = {}, transfer) => new Promise((res, rej) => {
    if (!w) { w = new Worker('/store-worker.js'); w.onmessage = e => { const p = pending.get(e.data.rid); if (!p) return; pending.delete(e.data.rid); e.data.ok ? p.res(e.data.out) : p.rej(new Error(e.data.err)); }; }
    const rid = ++n; pending.set(rid, { res, rej }); w.postMessage({ op, rid, ...args }, transfer || []);
  });
  return {
    usable: async () => ok != null ? ok : (ok = await call('probe').then(() => true, () => false)),
    open: (name, keep) => call('open', { name, keep }),
    write: (name, offset, data) => call('write', { name, offset, data }, [data]),
    close: name => call('close', { name }),
    remove: name => call('delete', { name }),
    list: () => call('list'),
    file: async (name, realName, type) => {
      const d = await (await navigator.storage.getDirectory()).getDirectoryHandle('drop');
      const blob = await (await d.getFileHandle(name)).getFile();
      return new File([blob], realName, { type: type || blob.type });
    },
  };
})();
async function dropFiles(x) {
  if (x.dir !== 'in') return;
  for (let i = 0; i < x.meta.length; i++) store.remove(x.xid + '-' + i).catch(() => {});
  forgetReceived(x.xid);
}
// Received transfers are remembered (names, sizes, who from) until saved and cleared, so they're
// still listed after the page reloads or the phone restarts. Kept for 7 days.
const KEEP_RECEIVED = 7 * 24 * 60 * 60 * 1000;
async function rememberReceived(x) {
  const list = ((await idb.get('received')) || []).filter(r => r.xid !== x.xid);
  list.push({ xid: x.xid, fid: x.fid, from: (friends[x.fid] || {}).name || 'Someone', meta: x.meta, total: x.total, at: Date.now() });
  await idb.set('received', list.slice(-100));
}
// Saved: remember when, so "clear after saving" knows what it may delete
async function markSaved(x) {
  x.savedAt = Date.now();
  if (x.state === 'done' && x.dir === 'in') { x.note = 'Saved.'; render(); }
  const list = (await idb.get('received')) || [];
  const r = list.find(r => r.xid === x.xid);
  if (r) { r.savedAt = x.savedAt; await idb.set('received', list); }
}
// Clear received files some time after they were saved (Settings); unsaved ones stay up to 7 days
async function autoDelete() {
  const hours = pref('autoDeleteH', 0);
  if (!hours) return;
  const list = (await idb.get('received')) || [];
  for (const r of list) {
    if (r.savedAt && Date.now() - r.savedAt > hours * 3600 * 1000) {
      const x = xfers.get(r.xid) || { xid: r.xid, dir: 'in', meta: r.meta };
      await dropFiles(x); xfers.delete(r.xid);
    }
  }
  render();
}
setInterval(() => autoDelete().catch(() => {}), 10 * 60 * 1000);
async function forgetReceived(xid) {
  const list = (await idb.get('received')) || [];
  await idb.set('received', list.filter(r => r.xid !== xid));
}
// On start: list what's still there; delete only unfinished leftovers and anything older than 7 days
async function restoreReceived() {
  let names = [];
  try { names = await store.list(); } catch (e) { return; }
  const have = new Set(names);
  const list = ((await idb.get('received')) || []).filter(r => Date.now() - r.at < KEEP_RECEIVED);
  const kept = [];
  for (const r of list) {
    if (!r.meta.every((m, i) => have.has(r.xid + '-' + i))) continue; // its files are gone
    kept.push(r);
    if (!xfers.has(r.xid)) {
      xfers.set(r.xid, { xid: r.xid, dir: 'in', fid: r.fid, fromName: r.from, meta: r.meta, total: r.total, done: r.total,
        state: 'done', note: r.savedAt ? 'Saved.' : 'Received earlier. Save it before clearing.', at: r.at, speed: 0, got: [], fi: 0,
        savedAt: r.savedAt, logged: true });
    }
  }
  await idb.set('received', kept);
  const keep = new Set(kept.flatMap(r => r.meta.map((m, i) => r.xid + '-' + i)));
  for (const n of names) if (!keep.has(n) && !n.startsWith('.')) store.remove(n).catch(() => {});
  render();
  autoDelete().catch(() => {});
}
async function filesOf(x) { return Promise.all(x.meta.map((m, i) => store.file(x.xid + '-' + i, m.name, m.type))); }
// Is the service worker that can stream saves in charge yet? Right after an update the old one
// may still be, and it would send the save to the server ("Page not found"). The new one answers
// 204 for a file that doesn't exist; anything else means use the in-page download instead.
let streamOk = false;
async function streamReady() {
  if (!navigator.serviceWorker || !navigator.serviceWorker.controller) return false;
  if (streamOk) return true;
  try {
    const r = await fetch('/save/probe-0?name=probe', { cache: 'no-store' });
    streamOk = r.status === 204;
  } catch (e) { streamOk = false; }
  return streamOk;
}
if (navigator.serviceWorker) navigator.serviceWorker.addEventListener('controllerchange', () => { streamOk = false; });
async function saveAll(x, share, auto = false) {
  try {
    if (!share && !isAndroid && !isIOS && await streamReady()) {
      // Streamed by the service worker straight from storage: works for any size
      for (let i = 0; i < x.meta.length; i++) {
        const m = x.meta[i];
        location.assign(`/save/${x.xid}-${i}?name=${encodeURIComponent(m.name)}&type=${encodeURIComponent(m.type || '')}`);
        await sleep(900);
      }
    } else {
      const files = await filesOf(x);
      if (share && navigator.canShare && navigator.canShare({ files })) { await navigator.share({ files }); return; }
      for (const fl of files) { await download(fl); await sleep(600); }
    }
    markSaved(x);
    if (isAndroid) toast(auto ? `Saved ${x.meta.length === 1 ? x.meta[0].name : x.meta.length + ' files'} automatically to the Download album.`
      : 'Saved. Gallery and Google Photos show them in the Download album.');
    else if (auto) toast(`Saved ${x.meta.length === 1 ? x.meta[0].name : x.meta.length + ' files'} to Downloads automatically.`);
  } catch (e) {
    if (e.name === 'AbortError') return;
    toast(e.name === 'NotFoundError'
      ? 'These files are no longer on this phone (the browser cleared its storage). Ask them to send them again.'
      : "Couldn't open the files: " + e.message);
  }
}
// Phones (and laptops before the service worker runs): a direct link to the file. Up to 700 MB it is
// an in-memory copy; bigger files link to the stored file itself.
async function download(file) {
  let blob = file;
  const type = file.type || 'application/octet-stream';
  if (file.size <= 700 * 1048576) {
    try { blob = new Blob([await file.arrayBuffer()], { type }); } catch (e) { blob = file; }
  }
  const a = el('a'); a.href = URL.createObjectURL(blob); a.download = file.name; a.rel = 'noopener';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5 * 60 * 1000);
}

// ---------------------------------------------------------------- notifications
// Turned on per device. The push address goes only to friends; /api/ping sends the ping.
let myPush = null;
const pushSupported = () => 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
const standalone = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
function validPush(p) {
  if (!p || typeof p.endpoint !== 'string' || !p.endpoint.startsWith('https://') || p.endpoint.length > 1000) return null;
  if (!p.keys || typeof p.keys.p256dh !== 'string' || typeof p.keys.auth !== 'string') return null;
  return { endpoint: p.endpoint, keys: { p256dh: p.keys.p256dh.slice(0, 200), auth: p.keys.auth.slice(0, 100) } };
}
async function ping(sub, from, count, kind = 'files') {
  try {
    const r = await fetch('/api/ping', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sub, from, count, kind }) });
    return await r.json();
  } catch (e) { return { ok: false }; }
}
async function serverKey() {
  const r = await fetch('/api/ping', { cache: 'no-store' });
  const o = await r.json().catch(() => ({}));
  if (!r.ok || !o.key) throw new Error(o.err || 'Notifications are not set up on the site yet.');
  return o.key;
}
const keyOf = sub => sub && sub.options && sub.options.applicationServerKey ? b64u(sub.options.applicationServerKey) : '';
// On start: pick up this device's subscription (made again if the site's key changed)
let pushError = null; // why the phone gave no push address (shown to the user)
async function refreshPush() {
  myPush = null; pushError = null;
  if (!pushSupported() || Notification.permission !== 'granted') return renderPush();
  try {
    const reg = await Promise.race([navigator.serviceWorker.ready, sleep(6000).then(() => null)]);
    if (!reg) throw new Error('the app is still loading; try again in a moment');
    let sub = await reg.pushManager.getSubscription();
    const key = await serverKey();
    if (sub && keyOf(sub) && keyOf(sub) !== key) { await sub.unsubscribe(); sub = null; }
    if (!sub) {
      try { sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unb64u(key) }); }
      catch (e) { // a stale subscription can block a new one: clear it and try once more
        const old = await reg.pushManager.getSubscription();
        if (!old) throw e;
        await old.unsubscribe();
        sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unb64u(key) });
      }
    }
    myPush = sub ? validPush(sub.toJSON()) : null;
    if (!myPush) throw new Error('The browser returned an empty push address.');
  } catch (e) { myPush = null; pushError = e; }
  renderPush();
  leavePushAddress();
}
async function enablePush() {
  try {
    if ((await Notification.requestPermission()) !== 'granted') { toast('Notifications were not allowed.'); return renderPush(); }
    await serverKey(); // says plainly if the site's push keys aren't set up yet
    await refreshPush();
    if (!myPush) throw new Error(pushHelp(pushError));
    announce(); // tell friends straight away
    const r = await ping(myPush, 'test', 0);
    toast(r.ok ? 'Notifications are on. A test notification is on its way.' : 'Notifications are on, but the test ping failed.');
  } catch (e) { toast("Couldn't turn on notifications: " + e.message); }
  renderPush();
}
// Turn a subscribe failure into what to do about it
function pushHelp(e) {
  const name = (e && e.name) || '', msg = String((e && e.message) || '');
  if (name === 'NotAllowedError') return 'notifications are blocked for this site. Allow them in the browser or phone settings.';
  if (name === 'AbortError' || /push service|registration failed/i.test(msg)) {
    if (isAndroid) return "this browser couldn't reach its push service. Use Chrome (or Samsung Internet) with Google Play services on. "
      + "In Brave: Settings → Privacy → turn on \"Use Google services for push messaging\". Phones without Google services (e.g. newer Huawei) can't receive these.";
    return "this browser couldn't reach its push service. Try Chrome, Edge, Firefox or Safari.";
  }
  if (/loading/i.test(msg)) return 'the app is still starting. Wait a few seconds and tap Turn on again.';
  return (msg || name || 'unknown error') + '. Close Drop completely, open it again and tap Turn on.';
}
function renderPush() {
  const card = $('notify'), btn = $('notifyBtn'), text = $('notifyText');
  if (!card) return;
  // A dot on the settings button while notifications could be turned on but aren't
  $('settingsBtn').classList.toggle('attn', pushSupported() && Notification.permission !== 'denied' && !(Notification.permission === 'granted' && myPush));
  card.hidden = false; btn.hidden = false;
  if (!pushSupported()) {
    if (isIOS && !standalone()) {
      text.textContent = 'To be pinged when friends send you files, add Drop to your Home Screen (Share → Add to Home Screen) and open it from there.';
      btn.hidden = true;
    } else card.hidden = true;
    return;
  }
  if (Notification.permission === 'denied') {
    text.textContent = 'Blocked. Allow notifications for this site in your browser or phone settings to be pinged.';
    btn.hidden = true;
  } else if (Notification.permission === 'granted' && myPush) {
    text.textContent = 'On. Friends can ping you when they send files, even when Drop is closed.';
    btn.textContent = 'Test';
  } else if (Notification.permission === 'granted' && pushError) {
    text.textContent = "Couldn't turn on: " + pushHelp(pushError);
    btn.textContent = 'Try again';
  } else {
    text.textContent = 'Get pinged when a friend sends you files, even when Drop is closed.';
    btn.textContent = 'Turn on';
  }
}
$('notifyBtn').addEventListener('click', async () => {
  if (Notification.permission === 'granted' && myPush) {
    const r = await ping(myPush, 'test', 0);
    toast(r.ok ? 'Test notification sent.' : (r.gone ? 'This device stopped accepting pings. Tap Turn on again.' : 'The test ping failed.'));
    if (r.gone) { myPush = null; renderPush(); }
  } else enablePush();
});

// ---------------------------------------------------------------- page
let toastTimer = null;
function toast(text) {
  const t = $('toast');
  t.textContent = text; t.hidden = false;
  if (t.showPopover) { try { t.hidePopover(); } catch (e) {} try { t.showPopover(); } catch (e) {} } // re-shown = on top of the newest sheet
  else { const open = [...document.querySelectorAll('dialog[open]')].pop(); (open || document.body).append(t); } // older browsers: inside the sheet
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; if (t.hidePopover) try { t.hidePopover(); } catch (e) {} }, 4500);
}
function buzz() { try { navigator.vibrate && navigator.vibrate(60); } catch (e) {} }

const STATE_TEXT = { asked: 'Wants to send you', connecting: 'Connecting…', waiting: 'Waiting', sending: 'Sending', receiving: 'Receiving',
  lost: 'Paused', done: 'Done', declined: 'Declined', cancelled: 'Cancelled', failed: 'Failed' };

function render() {
  $('relay').className = 'dot ' + (relayUp ? 'on' : '');
  $('relayText').textContent = relayUp ? 'Online' : 'Connecting…';
  $('meName').textContent = me ? me.name : '';
  // friends: rebuilt only when something about them changed (a rebuild under a finger loses the tap)
  const list = $('friends');
  const fs = Object.values(friends).sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
  $('noFriends').hidden = fs.length > 0 || requests.size > 0;
  const fsig = JSON.stringify([fs.map(f => [f.id, f.name, f.nick, f.emoji, f.color, f.confirmed, online(f.id), !!f.push]), [...requests.keys()]]);
  if (fsig !== friendsSig) {
    friendsSig = fsig; list.textContent = '';
    // People who opened one of our shared links: add them only if we say so
    for (const r of requests.values()) {
      const li = el('li', 'friend request');
      const info = el('div', 'who');
      info.append(el('b', '', r.name), el('small', '', 'Wants to be your friend (used your shared link)'));
      const yes = el('button', 'btn', 'Add'), no = el('button', 'btn quiet', 'Ignore');
      yes.addEventListener('click', () => answerRequest(r, true));
      no.addEventListener('click', () => answerRequest(r, false));
      li.append(el('span', 'dot on'), info, yes, no);
      list.append(li);
    }
  } else fs.length = 0;
  for (const f of fs) {
    const li = el('li', 'friend');
    const dot = el('span', 'avatar');
    dot.textContent = f.emoji || nameOf(f).trim().charAt(0).toUpperCase() || '?';
    if (f.color) dot.style.background = f.color;
    if (online(f.id)) dot.classList.add('online');
    dot.title = online(f.id) ? 'Has Drop open' : 'Not open right now';
    const info = el('div', 'who');
    info.title = 'Nickname, colour and safety code';
    info.addEventListener('click', () => openFriend(f));
    dot.addEventListener('click', () => openFriend(f));
    const until = f.hello && new Date(f.hello.until).toLocaleString([], { weekday: 'short', hour: 'numeric', minute: '2-digit' });
    const pending = !f.hello ? 'Waiting for them to confirm…'
      : f.hello.until < Date.now() ? 'The link expired. Ask them for a new one.'
      : f.hello.link ? `Waiting for them to open Drop and accept (until ${until})` : 'Waiting for them to confirm…';
    const reach = f.push ? 'gets notifications' : "can't be pinged yet";
    info.append(el('b', '', nameOf(f)), el('small', '', !f.confirmed ? pending : online(f.id) ? `Has Drop open · ${reach}` : `Not open right now · ${reach}`));
    const send = el('button', 'btn', 'Send');
    send.disabled = !f.confirmed;
    send.addEventListener('click', () => openSend(f));
    const more = el('button', 'iconbtn', '×');
    more.setAttribute('aria-label', `Remove ${f.name}`);
    more.addEventListener('click', () => removeFriend(f));
    li.append(dot, info, send, more);
    list.append(li);
  }
  // transfers: a card is rebuilt only when its state changes; progress is updated in place
  // Incoming waiting for an answer come first, then the newest
  const xs = [...xfers.values()].sort((a, b) => ((b.state === 'asked') - (a.state === 'asked')) || (b.at - a.at));
  for (const [xid, c] of cards) if (!xfers.has(xid)) { c.el.remove(); cards.delete(xid); }
  for (const dir of ['in', 'out']) {
    const xl = $(dir === 'in' ? 'xIn' : 'xOut');
    const mine = xs.filter(x => x.dir === dir);
    $(dir === 'in' ? 'noIn' : 'noOut').hidden = mine.length > 0;
    const live = mine.filter(x => !['done', 'declined', 'cancelled', 'failed'].includes(x.state)).length;
    $(dir === 'in' ? 'inCount' : 'outCount').textContent = live ? `${live} active` : '';
    mine.forEach((x, i) => {
      const key = `${x.state}|${x.note}|${nameOf(friends[x.fid])}`;
      let c = cards.get(x.xid);
      if (!c || c.key !== key) {
        const fresh = { key, el: card(x) };
        if (c) c.el.replaceWith(fresh.el);
        c = fresh; cards.set(x.xid, c);
      }
      if (xl.children[i] !== c.el) xl.insertBefore(c.el, xl.children[i] || null);
      progress(x, c.el);
    });
  }
  // Tab badge: how many need an answer, or are moving right now
  const asked = xs.filter(x => x.state === 'asked').length;
  const moving = xs.filter(x => ['connecting', 'sending', 'receiving', 'lost', 'waiting'].includes(x.state)).length;
  const b = $('xBadge');
  b.hidden = !(asked || moving);
  b.textContent = asked || moving;
  b.classList.toggle('ask', asked > 0);
  // Someone wants to send us something: bring Transfers forward (once per offer)
  for (const x of xs) if (x.state === 'asked' && !x.shown) { x.shown = true; if (!document.querySelector('dialog[open]')) showTab('xfers'); }
}
let friendsSig = '';
const cards = new Map(); // xid -> { key, el }
const pctOf = x => x.total ? Math.min(100, Math.round(100 * x.done / x.total)) : (x.state === 'done' ? 100 : 0);
function statusText(x) {
  let s = STATE_TEXT[x.state] || x.state;
  if ((x.state === 'sending' || x.state === 'receiving') && !x.note) s += ` · ${pctOf(x)}%` + (x.speed ? ` · ${fmtSize(Math.round(x.speed))}/s` : '');
  if (x.note) s += ` · ${x.note}`;
  return s;
}
function progress(x, c) {
  const fill = c.querySelector('.bar i'), st = c.querySelector('.x-status');
  if (fill) fill.style.width = pctOf(x) + '%';
  if (st) { const t = statusText(x); if (st.textContent !== t) st.textContent = t; }
}
function card(x) {
  const f = friends[x.fid] || { name: x.fromName || 'Someone' };
  const c = el('div', 'xfer ' + x.state);
  const head = el('div', 'x-head');
  head.append(el('b', '', x.dir === 'out' ? `To ${nameOf(f)}` : `From ${nameOf(f)}`),
    el('small', '', `${x.meta.length} ${x.meta.length === 1 ? 'file' : 'files'} · ${fmtSize(x.total)}`));
  c.append(head);
  // Each file with its real format and size (shows whether you got the HEIC/HEVC originals)
  const list = el('ul', 'x-files');
  for (const m of x.meta.slice(0, 4)) {
    const li = el('li');
    li.append(el('span', 'x-name', m.name), el('span', 'x-fmt', [m.fmt, fmtSize(m.size)].filter(Boolean).join(' · ')));
    list.append(li);
  }
  if (x.meta.length > 4) list.append(el('li', 'x-more', `and ${x.meta.length - 4} more`));
  c.append(list);
  if (['sending', 'receiving', 'lost', 'connecting', 'waiting', 'done'].includes(x.state) || x.done) {
    const bar = el('div', 'bar'), fill = el('i');
    bar.append(fill); c.append(bar);
  }
  c.append(el('div', 'x-status', statusText(x)));
  const row = el('div', 'x-actions');
  const btn = (text, cls, fn) => { const b = el('button', 'btn ' + cls, text); b.addEventListener('click', fn); row.append(b); return b; };
  if (x.state === 'asked') {
    btn('Accept', '', () => accept(x, x.sdp));
    btn('Decline', 'quiet', () => decline(x));
  }
  if (x.dir === 'in' && x.state === 'done') {
    const canShare = !!(navigator.canShare && navigator.share);
    let hint = '';
    if (isIOS && canShare) { // a web page can't write to Photos itself: the share sheet's Save does
      btn('Save to Photos', '', () => saveAll(x, true));
      hint = 'In the sheet, tap Save Image / Save Video (or Save to Files for documents).';
    } else if (isAndroid) { // downloads land in the Download album of Gallery and Google Photos
      btn('Save to Gallery', '', () => saveAll(x, false));
      if (canShare) btn('Share…', 'quiet', () => saveAll(x, true));
      hint = 'Saved into the Download album (Gallery, or Google Photos → Library → On this device).'
        + (canShare ? ' If Chrome says it can’t download, tap Share… and pick Files or Gallery.' : '');
    } else {
      btn('Download', '', () => saveAll(x, false));
      if (window.showDirectoryPicker) btn('Save to folder…', 'quiet', () => saveToFolder(x));
      if (canShare) btn('Share…', 'quiet', () => saveAll(x, true));
    }
    btn('Clear', 'quiet', () => { dropFiles(x); xfers.delete(x.xid); render(); });
    if (hint) c.append(el('div', 'x-hint', hint));
  }
  if (x.dir === 'out' && (x.state === 'lost' || x.state === 'waiting')) btn('Try again', '', () => sendOffer(x));
  if (x.dir === 'out' && x.state === 'waiting' && (friends[x.fid] || {}).push) btn('Ping again', 'quiet', () => pingFor(x));
  if (['connecting', 'waiting', 'sending', 'receiving', 'lost'].includes(x.state)) {
    btn('Cancel', 'quiet', () => { const fr = friends[x.fid]; if (fr) signal(fr, { t: 'cancel', xid: x.xid }); closePc(x); setState(x, 'cancelled'); dropFiles(x); });
  }
  if (['declined', 'cancelled', 'failed'].includes(x.state) || (x.dir === 'out' && x.state === 'done')) {
    btn('Clear', 'quiet', () => { dropFiles(x); xfers.delete(x.xid); render(); });
  }
  if (row.childElementCount) { const h = c.querySelector('.x-hint'); c.insertBefore(row, h); }
  return c;
}

async function removeFriend(f) {
  if (!confirm(`Remove ${f.name}? You won't be able to send each other files until you add each other again.`)) return;
  await signal(f, { t: 'bye' });
  delete friends[f.id];
  keyCache.delete(f.id);
  await saveFriends();
  render();
}

// File pickers: photos & videos (asks the phone for the originals: HEIC, HEVC) or any files
let pickFor = null;
const sendSheet = $('sendSheet');
function openSend(f) {
  pickFor = f.id;
  $('sendTitle').textContent = `Send to ${nameOf(f)}`;
  if (sendSheet.showModal) sendSheet.showModal(); else sendSheet.setAttribute('open', '');
}
const pickWith = input => { if (sendSheet.open) sendSheet.close(); $(input).value = ''; $(input).click(); };
$('pickMediaBtn').addEventListener('click', () => pickWith('pickMedia'));
$('pickFilesBtn').addEventListener('click', () => pickWith('pick'));
$('sendClose').addEventListener('click', () => sendSheet.close());
for (const id of ['pick', 'pickMedia']) $(id).addEventListener('change', e => {
  const f = friends[pickFor];
  if (!f) { toast('Pick a friend first, then tap Send.'); return; }
  if (!e.target.files || !e.target.files.length) return;
  startSend(f, e.target.files);
});

// Add-friend sheet: our code, or scan theirs
const addSheet = $('addSheet');
function openAdd() {
  invite = { token: rand(12), until: Date.now() + 10 * 60 * 1000 };
  try {
    const qr = qrcode(0, 'M'); qr.addData(inviteUrl()); qr.make();
    $('myQr').innerHTML = qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
  } catch (e) { $('myQr').textContent = 'QR code unavailable.'; }
  $('myCodeName').textContent = me.name;
  if (addSheet.showModal) addSheet.showModal(); else addSheet.setAttribute('open', '');
}
function closeAdd() { invite = null; if (addSheet.open) addSheet.close(); }
$('addBtn').addEventListener('click', openAdd);
$('addClose').addEventListener('click', closeAdd);
addSheet.addEventListener('close', () => { invite = null; }); // the scanner has its own Close
$('copyInvite').addEventListener('click', async () => {
  const url = await newLink();
  const note = 'Works once, for 24 hours. You can close Drop: when they open the link, you\'ll be asked to add them next time you open Drop.';
  try {
    if (navigator.share) { await navigator.share({ title: `Add ${me.name} on Drop`, url }); toast(note); return; }
  } catch (e) { if (e.name === 'AbortError') return; }
  try { await navigator.clipboard.writeText(url); toast('Link copied. ' + note); }
  catch (e) { toast("Couldn't copy the link. Let them scan the code instead."); }
});

// QR scanner (BarcodeDetector where available, else jsQR, like the remote)
let camStream = null, scanning = false;
const loadScript = src => new Promise((res, rej) => {
  if (document.querySelector(`script[src="${src}"]`)) return res();
  const s = document.createElement('script'); s.src = src; s.onload = res; s.onerror = rej; document.head.appendChild(s);
});
function stopScanner() { scanning = false; if (camStream) camStream.getTracks().forEach(t => t.stop()); camStream = null; $('scanner').hidden = true; }
async function openScanner() {
  const msg = $('scanMsg');
  msg.textContent = "Point at your friend's Drop code";
  $('scanner').hidden = false;
  try { camStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false }); }
  catch (e) { msg.textContent = 'Camera access is off. Allow the camera for this site, or ask your friend to send their link.'; return; }
  const cam = $('cam'); cam.srcObject = camStream; try { await cam.play(); } catch (e) {}
  let detector = null;
  if ('BarcodeDetector' in window) { try { detector = new BarcodeDetector({ formats: ['qr_code'] }); } catch (e) {} }
  if (!detector) { try { await loadScript('/vendor/jsQR-1.4.0.js'); } catch (e) { msg.textContent = "Couldn't load the scanner."; return; } }
  const canvas = document.createElement('canvas'), ctx = canvas.getContext('2d', { willReadFrequently: true });
  scanning = true;
  const tick = async () => {
    if (!scanning) return;
    let text = null;
    if (cam.readyState >= 2 && cam.videoWidth) {
      try {
        if (detector) { const c = await detector.detect(cam); text = c[0] && c[0].rawValue; }
        else {
          const s = Math.min(1, 720 / Math.max(cam.videoWidth, cam.videoHeight));
          canvas.width = Math.round(cam.videoWidth * s); canvas.height = Math.round(cam.videoHeight * s);
          ctx.drawImage(cam, 0, 0, canvas.width, canvas.height);
          const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const code = window.jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' });
          text = code && code.data;
        }
      } catch (e) {}
    }
    if (text) {
      const o = parseInvite(text);
      if (o) { stopScanner(); closeAdd(); useInvite(o); return; }
      msg.textContent = "That isn't a Drop code.";
    }
    setTimeout(tick, 120);
  };
  tick();
}
// The add-friend box is a pop-up the browser draws above everything, camera included: close it first
$('scanBtn').addEventListener('click', () => { closeAdd(); openScanner(); });
$('scanClose').addEventListener('click', stopScanner);

// Storage protection: without it, the phone may wipe Drop (friends, received files) when space runs low
let persisted = null;
async function askPersist() {
  try {
    if (!navigator.storage) return;
    persisted = await navigator.storage.persisted();
    if (!persisted && navigator.storage.persist) persisted = await navigator.storage.persist();
  } catch (e) {}
  renderStorage();
}
async function renderStorage() {
  const elx = $('storageText');
  if (!elx) return;
  let room = '';
  try { const e = await navigator.storage.estimate(); if (e.quota) room = ` Drop can use about ${fmtSize(Math.max(0, e.quota - e.usage))} more here.`; } catch (e) {}
  elx.textContent = (persisted
    ? 'Protected: the phone won\u2019t clear Drop\u2019s friends and received files to free up space.'
    : (isIOS ? 'Not protected yet. Add Drop to your Home Screen and open it from there, so iOS keeps its data.'
      : 'Not protected: when the phone is low on space it may clear Drop\u2019s friends and received files. Install Drop (\u22ee \u2192 Add to Home screen) and turn on notifications, then reopen it.'))
    + room;
}

// Settings sheet
const settingsSheet = $('settingsSheet');
$('settingsBtn').addEventListener('click', () => { render(); renderPush(); askPersist(); renderPrefs(); renderLockPref(); if (settingsSheet.showModal) settingsSheet.showModal(); else settingsSheet.setAttribute('open', ''); });
$('settingsClose').addEventListener('click', () => settingsSheet.close());
settingsSheet.addEventListener('click', e => { if (e.target === settingsSheet) settingsSheet.close(); });

// Name
$('nameBtn').addEventListener('click', async () => {
  const n = cleanName(prompt('Name this device (your friends see it):', me.name));
  if (!n || n === me.name) return;
  me.name = n; await idb.set('me', me); announce(); render();
});

document.addEventListener('visibilitychange', () => {
  if (document.hidden) { if (scanning) stopScanner(); notifyPaused(); return; }
  closePausedNote();
  announce(); keepAwake(); collectMailbox();
  for (const x of xfers.values()) if (x.dir === 'out' && x.state === 'lost') sendOffer(x); // back from the background
});
setInterval(render, 5000); // presence dots age out
// Back in Drop: the "paused" notification has done its job
async function closePausedNote() {
  try {
    const reg = navigator.serviceWorker && await navigator.serviceWorker.getRegistration();
    if (reg) (await reg.getNotifications({ tag: 'drop-paused' })).forEach(n => n.close());
  } catch (e) {}
}

// ---------------------------------------------------------------- a friend: nickname, look, safety code
const EMOJI = ['❤️', '😊', '😎', '🌸', '🐶', '🐱', '⭐', '🔥', '🌈', '🎧', '🏠', '💼'];
const COLORS = ['#2F6BFF', '#1F9D55', '#D93F3F', '#D98E04', '#8E44AD', '#E91E63', '#00897B', '#5D6D7E'];
let editing = null;
// Same on both phones: a hash of both public keys. If the codes match, nobody sat in the middle when you paired.
async function safetyCode(f) {
  const both = [me.pub, f.pub].sort().join('|');
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('pr-drop-safety|' + both)));
  const groups = [];
  for (let i = 0; i < 12; i += 2) groups.push(String(((h[i] << 8) | h[i + 1]) % 10000).padStart(4, '0'));
  return groups.join(' ');
}
async function openFriend(f) {
  editing = { id: f.id, emoji: f.emoji || '', color: f.color || '' };
  $('friendTitle').textContent = nameOf(f);
  $('friendTheirName').textContent = f.name;
  $('friendNick').value = f.nick || '';
  const em = $('friendEmoji'); em.textContent = '';
  for (const e of ['', ...EMOJI]) {
    const b = el('button', 'pick' + (editing.emoji === e ? ' on' : ''), e || 'Aa');
    b.type = 'button'; b.setAttribute('aria-label', e ? 'Emoji ' + e : 'Use their initial');
    b.addEventListener('click', () => { editing.emoji = e; em.querySelectorAll('.pick').forEach(x => x.classList.toggle('on', x === b)); });
    em.append(b);
  }
  const co = $('friendColor'); co.textContent = '';
  for (const c of ['', ...COLORS]) {
    const b = el('button', 'swatch' + (editing.color === c ? ' on' : ''));
    b.type = 'button'; b.setAttribute('aria-label', c ? 'Colour ' + c : 'Default colour');
    if (c) b.style.background = c; else b.classList.add('none');
    b.addEventListener('click', () => { editing.color = c; co.querySelectorAll('.swatch').forEach(x => x.classList.toggle('on', x === b)); });
    co.append(b);
  }
  $('friendCode').textContent = f.confirmed ? await safetyCode(f) : 'Available once they\u2019ve confirmed.';
  const sh = $('friendSheet'); if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
}
$('friendSave').addEventListener('click', async () => {
  const f = friends[editing && editing.id];
  if (f) {
    const nick = cleanName($('friendNick').value);
    if (nick && nick !== f.name) f.nick = nick; else delete f.nick;
    if (editing.emoji) f.emoji = editing.emoji; else delete f.emoji;
    if (editing.color) f.color = editing.color; else delete f.color;
    await saveFriends();
  }
  $('friendSheet').close(); render();
});
$('friendRemove').addEventListener('click', () => { const f = friends[editing && editing.id]; $('friendSheet').close(); if (f) removeFriend(f); });
$('friendClose').addEventListener('click', () => $('friendSheet').close());

// ---------------------------------------------------------------- settings: saving, clean-up, history
function renderPrefs() {
  const auto = $('prefAutoSave');
  auto.checked = pref('autoSave', false) && !isIOS;
  auto.disabled = isIOS;
  $('prefAutoSaveNote').textContent = isIOS
    ? 'iPhone only saves to Photos after a tap (Apple\u2019s rule), so this isn\u2019t available here.'
    : isAndroid ? 'Received files go straight to the Download album (Gallery / Google Photos).' : 'Received files go straight to your Downloads folder.';
  $('prefAutoDelete').value = String(pref('autoDeleteH', 0));
}
// Theme: Auto / Light / Dark (theme-boot.js applies it before the page draws)
function applyTheme(t) {
  if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  else document.documentElement.removeAttribute('data-theme');
  const dark = t === 'dark' || (t !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches);
  document.querySelectorAll('meta[name=theme-color]').forEach(m => { m.setAttribute('content', dark ? '#16181C' : '#F2F3F5'); m.removeAttribute('media'); });
}
const themeNow = () => { try { return localStorage.getItem('drop-theme') || 'auto'; } catch (e) { return 'auto'; } };
$('prefTheme').value = themeNow();
$('prefTheme').addEventListener('change', e => { try { localStorage.setItem('drop-theme', e.target.value); } catch (err) {} applyTheme(e.target.value); });
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => applyTheme(themeNow()));
applyTheme(themeNow());
$('prefAutoSave').addEventListener('change', e => setPref('autoSave', e.target.checked));
$('prefAutoDelete').addEventListener('change', e => { setPref('autoDeleteH', Number(e.target.value) || 0); autoDelete().catch(() => {}); });
var historyFilter = 'all';
async function renderHistory() {
  const all = ((await idb.get('history')) || []).slice().reverse();
  const list = all.filter(h => historyFilter === 'all' || h.dir === historyFilter);
  const box = $('historyList'); box.textContent = '';
  $('historyEmpty').hidden = list.length > 0;
  $('historyEmpty').textContent = all.length ? (historyFilter === 'in' ? 'Nothing received yet.' : 'Nothing sent yet.') : 'Nothing sent or received yet.';
  $('historyClear').hidden = all.length === 0;
  const word = { done: 'Done', failed: 'Failed', declined: 'Declined', cancelled: 'Cancelled' };
  const today = new Date().toDateString(), yest = new Date(Date.now() - 864e5).toDateString();
  let day = '', ul = null;
  for (const h of list.slice(0, 200)) {
    const d = new Date(h.at), ds = d.toDateString();
    if (ds !== day) { // one group per day
      day = ds;
      box.append(el('p', 'h-day', ds === today ? 'Today' : ds === yest ? 'Yesterday' : d.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short', year: d.getFullYear() === new Date().getFullYear() ? undefined : 'numeric' })));
      ul = el('ul', 'h-list'); box.append(ul);
    }
    const f = friends[h.fid];
    const li = el('li', 'h-item ' + h.state);
    const av = el('span', 'avatar small');
    av.textContent = (f && f.emoji) || ((f && nameOf(f)) || h.who || '?').trim().charAt(0).toUpperCase();
    if (f && f.color) av.style.background = f.color;
    const info = el('div', 'h-info');
    const what = h.n === 1 ? h.first : `${h.n} files`;
    info.append(el('span', 'h-main', `${h.dir === 'out' ? 'To' : 'From'} ${(f && nameOf(f)) || h.who}`),
      el('span', 'h-what', what),
      el('span', 'h-meta', `${fmtSize(h.total)} · ${word[h.state] || h.state} · ${d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`));
    li.append(el('span', 'h-dir ' + h.dir, h.dir === 'out' ? '\u2191' : '\u2193'), av, info);
    ul.append(li);
  }
}
document.querySelectorAll('.chip[data-hf]').forEach(c => c.addEventListener('click', () => {
  historyFilter = c.dataset.hf;
  document.querySelectorAll('.chip[data-hf]').forEach(o => o.classList.toggle('on', o === c));
  renderHistory();
}));

// ---------------------------------------------------------------- tabs: Friends, Transfers, History
var tab = 'friends'; // var: render() can run before this line
function showTab(name) {
  tab = name;
  for (const t of ['friends', 'xfers', 'history']) {
    $('tab-' + t).hidden = t !== name;
    const b = $('tabbtn-' + t);
    b.classList.toggle('on', t === name); b.setAttribute('aria-selected', String(t === name));
  }
  try { sessionStorage.setItem('drop-tab', name); } catch (e) {}
  if (name === 'history') renderHistory();
  window.scrollTo(0, 0);
}
document.querySelectorAll('.tab[data-tab]').forEach(b => b.addEventListener('click', () => showTab(b.dataset.tab)));
try { const t = sessionStorage.getItem('drop-tab'); if (t && $('tab-' + t)) showTab(t); } catch (e) {}
$('historyClear').addEventListener('click', async () => {
  if (!confirm('Clear the transfer history? (Files you received aren\u2019t touched.)')) return;
  await idb.set('history', []); renderHistory();
});

// ---------------------------------------------------------------- laptop: save to a folder, drag and drop, folders
async function saveToFolder(x) {
  let root;
  try { root = await window.showDirectoryPicker({ mode: 'readwrite' }); } catch (e) { return; } // cancelled
  try {
    for (let i = 0; i < x.meta.length; i++) {
      const m = x.meta[i];
      const parts = (m.path || m.name).split('/');
      let dir = root;
      for (const p of parts.slice(0, -1)) dir = await dir.getDirectoryHandle(p, { create: true });
      const file = await store.file(x.xid + '-' + i, m.name, m.type);
      const w = await (await dir.getFileHandle(parts[parts.length - 1] || m.name, { create: true })).createWritable();
      await file.stream().pipeTo(w);
    }
    markSaved(x);
    toast(`Saved ${x.meta.length === 1 ? x.meta[0].name : x.meta.length + ' files'} to the folder.`);
  } catch (e) { toast("Couldn't save to that folder: " + e.message); }
}
// Pick who gets files that were shared into Drop or dropped on it
function chooseFriend(files, note) {
  const fs = Object.values(friends).filter(f => f.confirmed);
  if (!fs.length) { toast('Add a friend first, then send.'); return; }
  if (fs.length === 1 && note === 'drop') { startSend(fs[0], files); return; }
  $('pickFriendTitle').textContent = `Send ${files.length === 1 ? files[0].name : files.length + ' files'} to…`;
  $('pickFriendNote').textContent = `${fmtSize(files.reduce((a, f) => a + f.size, 0))} in all.`;
  const list = $('pickFriendList'); list.textContent = '';
  for (const f of fs.sort((a, b) => nameOf(a).localeCompare(nameOf(b)))) {
    const b = el('button', 'btn' + (online(f.id) ? '' : ' quiet'), `${f.emoji ? f.emoji + ' ' : ''}${nameOf(f)}${online(f.id) ? ' · has Drop open' : ''}`);
    b.type = 'button';
    b.addEventListener('click', () => { $('pickFriendSheet').close(); startSend(f, files); });
    list.append(b);
  }
  const sh = $('pickFriendSheet'); if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
}
$('pickFriendClose').addEventListener('click', () => $('pickFriendSheet').close());
// Files shared from another app (Android: Share -> Drop), kept for us by the service worker
async function takeShared() {
  const shared = await idb.get('shared');
  if (location.search.includes('shared=')) history.replaceState(null, '', location.pathname);
  if (!shared) return;
  await idb.del('shared');
  if (Date.now() - shared.at > 30 * 60 * 1000 || !shared.files || !shared.files.length) return;
  chooseFriend(shared.files, 'share');
}
// Drag files or folders onto the page (laptop)
async function walkEntry(entry, path, out) {
  if (entry.isFile) {
    const f = await new Promise((res, rej) => entry.file(res, rej));
    if (path) try { Object.defineProperty(f, 'dropPath', { value: path + f.name }); } catch (e) {}
    out.push(f);
  } else if (entry.isDirectory) {
    const reader = entry.createReader();
    for (;;) {
      const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
      if (!batch.length) break;
      for (const e of batch) await walkEntry(e, path + entry.name + '/', out);
    }
  }
}
let dragDepth = 0;
document.addEventListener('dragenter', e => { if (e.dataTransfer && [...e.dataTransfer.types].includes('Files')) { dragDepth++; document.body.classList.add('dragging'); } });
document.addEventListener('dragleave', () => { if (--dragDepth <= 0) { dragDepth = 0; document.body.classList.remove('dragging'); } });
document.addEventListener('dragover', e => { if (e.dataTransfer && [...e.dataTransfer.types].includes('Files')) e.preventDefault(); });
document.addEventListener('drop', async e => {
  if (!e.dataTransfer || ![...e.dataTransfer.types].includes('Files')) return;
  e.preventDefault(); dragDepth = 0; document.body.classList.remove('dragging');
  const items = [...(e.dataTransfer.items || [])].map(i => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
  let files = [];
  try { if (items.length) for (const en of items) await walkEntry(en, '', files); } catch (err) { files = []; }
  if (!files.length) files = [...e.dataTransfer.files];
  if (files.length) chooseFriend(files, 'drop');
});
// "A whole folder" in the Send sheet (laptops: Chrome, Edge, Firefox, Safari on Mac)
if ('webkitdirectory' in document.createElement('input') && !isIOS && !isAndroid) $('pickFolderBtn').hidden = false;
$('pickFolderBtn').addEventListener('click', () => { if (sendSheet.open) sendSheet.close(); $('pickFolder').value = ''; $('pickFolder').click(); });
$('pickFolder').addEventListener('change', e => {
  const f = friends[pickFor];
  if (f && e.target.files && e.target.files.length) startSend(f, e.target.files);
});

// ---------------------------------------------------------------- app lock
// Face ID / fingerprint (a passkey made on this device, checked by the phone itself) or a PIN.
// It keeps others out of the Drop screen; it doesn't encrypt what's stored.
const lockMode = () => pref('lock', 'off');
let lockedAt = null, hiddenAt = 0;
async function pinHash(pin, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveBits']);
  return b64u(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64u(salt), iterations: 200000 }, k, 256));
}
function showLock() {
  if (lockMode() === 'off') return;
  lockedAt = Date.now();
  $('lockScreen').hidden = false;
  $('lockBio').hidden = lockMode() !== 'bio';
  $('lockPinForm').hidden = lockMode() !== 'pin';
  $('lockNote').textContent = '';
  if (lockMode() === 'pin') setTimeout(() => $('lockPin').focus(), 50);
}
function unlock() { lockedAt = null; $('lockScreen').hidden = true; $('lockPin').value = ''; }
async function bioCheck() {
  const id = pref('lockCred', '');
  await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), timeout: 60000,
    userVerification: 'required', allowCredentials: [{ type: 'public-key', id: unb64u(id) }] } });
}
$('lockBio').addEventListener('click', async () => {
  try { await bioCheck(); unlock(); } catch (e) { $('lockNote').textContent = "That didn't work. Try again."; }
});
$('lockPinForm').addEventListener('submit', async e => {
  e.preventDefault();
  const ok = (await pinHash($('lockPin').value, pref('pinSalt', ''))) === pref('pinHash', '');
  if (ok) unlock(); else { $('lockNote').textContent = 'Wrong PIN.'; $('lockPin').value = ''; }
});
async function bioAvailable() {
  try { return !!(window.PublicKeyCredential && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()); } catch (e) { return false; }
}
async function renderLockPref() {
  const sel = $('prefLock');
  sel.value = lockMode();
  const bio = await bioAvailable();
  sel.querySelector('option[value="bio"]').disabled = !bio;
  $('lockPrefNote').textContent = bio ? 'Ask for Face ID, fingerprint or a PIN to open Drop' : 'Ask for a PIN to open Drop (this device has no Face ID / fingerprint for websites)';
  $('pinSetForm').hidden = true;
}
$('prefLock').addEventListener('change', async e => {
  const v = e.target.value;
  if (v === 'off') { setPref('lock', 'off'); return; }
  if (v === 'pin') { $('pinSetForm').hidden = false; $('pinSet').focus(); e.target.value = lockMode(); return; }
  try { // a passkey for this device only, used just to ask the phone to check it's you
    const cred = await navigator.credentials.create({ publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { name: 'Drop', id: location.hostname },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'drop-lock', displayName: 'Drop app lock' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' }, timeout: 60000 } });
    setPref('lockCred', b64u(cred.rawId)); setPref('lock', 'bio');
    toast('App lock is on. Drop asks for Face ID / fingerprint when you open it.');
  } catch (err) { e.target.value = lockMode(); toast("Couldn't set up Face ID / fingerprint here. Try a PIN instead."); }
});
$('pinSetForm').addEventListener('submit', async e => {
  e.preventDefault();
  const pin = $('pinSet').value.trim();
  if (!/^\d{4,12}$/.test(pin)) { toast('Use 4 to 12 digits.'); return; }
  const salt = rand(16);
  setPref('pinSalt', salt); setPref('pinHash', await pinHash(pin, salt)); setPref('lock', 'pin');
  $('pinSet').value = ''; $('pinSetForm').hidden = true; $('prefLock').value = 'pin';
  toast('App lock is on. Drop asks for your PIN when you open it.');
});
// Lock again after a minute away
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (lockMode() !== 'off' && !lockedAt && hiddenAt && Date.now() - hiddenAt > 60000) showLock();
});

// ---------------------------------------------------------------- start
async function start() {
  showLock();
  if (!window.RTCPeerConnection || !window.crypto || !crypto.subtle || !window.indexedDB) {
    $('unsupported').hidden = false; return;
  }
  await loadMe();
  if (!me) {
    $('setup').hidden = false;
    const guess = /iPhone/.test(navigator.userAgent) ? 'iPhone' : /iPad/.test(navigator.userAgent) ? 'iPad' : /Android/.test(navigator.userAgent) ? 'Android phone' : 'Laptop';
    $('setupName').value = guess;
    await new Promise(res => $('setupForm').addEventListener('submit', e => { e.preventDefault(); if (cleanName($('setupName').value)) res(); }));
    await makeMe(cleanName($('setupName').value));
    $('setup').hidden = true;
  }
  $('main').hidden = false; $('tabs').hidden = false;
  if (!(await store.usable())) toast("This browser can't keep received files (private window?). You can still send.");
  askPersist();
  // Received files from an earlier visit stay listed until you save and clear them
  restoreReceived().catch(() => {});
  connectRelay();
  render();
  refreshPush().then(() => { announce(); leavePushAddress(); });
  collectMailbox();
  const inv = parseInvite(location.hash);
  if (inv) { history.replaceState(null, '', location.pathname); useInvite(inv); }
  takeShared().catch(() => {});
}
window.addEventListener('hashchange', () => { const inv = parseInvite(location.hash); if (inv && me) { history.replaceState(null, '', location.pathname); useInvite(inv); } });
if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) navigator.serviceWorker.register('/sw.js').catch(() => {});
start();
window.__drop = { xfers, friends: () => friends, me: () => me, send: (fid, files) => startSend(friends[fid], files), inviteUrl: () => (invite ? inviteUrl() : null), newLink, requests, setPush: p => { myPush = validPush(p); renderPush(); leavePushAddress(true); }, collectMailbox }; // for debugging in the console
})();
