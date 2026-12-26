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
const HIGH_WATER = 8 * 1024 * 1024; // pause sending when this much is queued (browsers refuse past ~16 MB)
const LOW_WATER = 2 * 1024 * 1024;  // ...and carry on the moment it drains to this (an event, not a timer)
const PER_BLOCK = 64;               // pieces read from disk at once (about 4 MB), the next block read ahead
const GROUP = 16;                   // pieces hashed and encrypted at the same time (WebCrypto runs them in parallel)
const WRITE_BATCH = 1024 * 1024;    // the receiver writes to storage in about 1 MB steps, not per piece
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
  return { get: k => tx('readonly', s => s.get(k)), set: (k, v) => tx('readwrite', s => s.put(v, k)), del: k => tx('readwrite', s => s.delete(k)), clear: () => tx('readwrite', s => s.clear()) };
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
  vault = (await idb.get('vault')) || null;
  friends = (await idb.get('friends')) || {};
  links = ((await idb.get('links')) || []).filter(l => !l.used && l.until > Date.now());
}
// A new user: a key pair, and its backup under the device key `raw` (kept in the passkey `pk`)
async function makeMe(name, raw, pk) {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  await setIdentity(jwk, name);
  await newVault(jwk, raw, pk);
}
// Use this key pair as "me". The private key is kept non-extractable from here on: only the
// encrypted copy in the vault (which needs the device key) can bring it back.
async function setIdentity(jwk, name) {
  const priv = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pub = new Uint8Array([4, ...unb64u(jwk.x), ...unb64u(jwk.y)]);
  const id = b64u(await crypto.subtle.digest('SHA-256', pub)).slice(0, 16);
  me = { id, name, pub: b64u(pub), priv };
  keyCache.clear();
  await idb.set('me', me);
}

// ---------------------------------------------------------------- backup (the vault), unlocked by a passkey
// Nobody types or keeps a key. The device key (20 random bytes) lives inside a passkey that the
// phone's password manager keeps and syncs (iCloud Keychain, Google Password Manager): it's the
// passkey's user handle, which the browser hands back only to this site, after Face ID or a
// fingerprint. So "I already use Drop" on a new phone or browser is one tap. From the device key
// the phone derives
// where its backup lives on the site (k), the secret that allows changing it (auth), and the key
// that encrypts it (never leaves the phone). The backup holds the key pair, name, friends and
// groups, so typing the device key in any browser brings back the same user: same id, same friends.
let vault = null; // { k, auth, aes (CryptoKey), priv: sealed private key, at, dirty, pk (passkey id), written }
const passkeysOk = () => !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create);
// Save the device key in a new passkey. Call it first thing in a tap (Safari wants the tap fresh).
async function makePasskey(raw, name) {
  if (!passkeysOk()) return null;
  try {
    const c = await navigator.credentials.create({ publicKey: {
      rp: { name: 'Drop', id: location.hostname },
      user: { id: raw, name: `${name} \u00b7 Drop`, displayName: name },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'preferred' },
      attestation: 'none', timeout: 120000 } });
    return c ? b64u(c.rawId) : null;
  } catch (e) { return null; } // cancelled, or no passkeys here
}
// The device key back from the user's passkey (the phone shows its passkey picker)
async function passkeyKey() {
  if (!passkeysOk()) throw new Error('This browser has no passkeys. Use the written key if you made one.');
  let a;
  try {
    a = await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: location.hostname, userVerification: 'preferred', timeout: 120000 } });
  } catch (e) { throw new Error(e && e.name === 'NotAllowedError' ? 'No passkey chosen. Tap again and pick your Drop passkey.' : "Couldn't open your passkeys. Try again."); }
  const h = a && a.response && a.response.userHandle;
  if (!h || h.byteLength !== 20) throw new Error("That passkey isn't a Drop backup.");
  return { raw: new Uint8Array(h), pk: b64u(a.rawId) };
}
// Tell the password manager a passkey no longer works (newer browsers), so it stops offering it
function forgetPasskey(pk) {
  try { if (pk && PublicKeyCredential.signalUnknownCredential) PublicKeyCredential.signalUnknownCredential({ rpId: location.hostname, credentialId: pk }).catch(() => {}); } catch (e) {}
}
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function keyText(bytes) {
  let bits = '', out = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  for (let i = 0; i + 5 <= bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5), 2)];
  return out.match(/.{1,4}/g).join('-');
}
function keyBytes(text) {
  const t = String(text || '').toUpperCase().replace(/0/g, 'O').replace(/1/g, 'I').replace(/8/g, 'B').replace(/[^A-Z2-7]/g, '');
  if (t.length !== 32) return null;
  let bits = '';
  for (const ch of t) bits += B32.indexOf(ch).toString(2).padStart(5, '0');
  return new Uint8Array(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
}
async function vaultKeys(raw) {
  const hk = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const kdf = info => ({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode('pr-drop-vault'), info: enc.encode(info) });
  const k = b64u(await crypto.subtle.deriveBits(kdf('pr-drop/vault/id'), hk, 128));
  const auth = b64u(await crypto.subtle.deriveBits(kdf('pr-drop/vault/auth'), hk, 256));
  const aes = await crypto.subtle.deriveKey(kdf('pr-drop/vault/key'), hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return { k, auth, aes };
}
async function sealBox(aes, obj, label) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(label) }, aes, enc.encode(JSON.stringify(obj)));
  return { n: b64u(iv), c: b64u(ct) };
}
async function openBox(aes, b, label) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(b.n), additionalData: enc.encode(label) }, aes, unb64u(b.c));
  return JSON.parse(dec.decode(pt));
}
const vaultApi = body => fetch('/api/vault', { method: 'POST', cache: 'no-store', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
// A backup of this key pair under device key `raw`
async function newVault(jwk, raw, pk = null, written = false) {
  const { k, auth, aes } = await vaultKeys(raw);
  vault = { k, auth, aes, priv: await sealBox(aes, { x: jwk.x, y: jwk.y, d: jwk.d }, 'priv'), at: 0, dirty: true, pk, written };
  await idb.set('vault', vault);
  await pushVault();
}
const backedUp = () => !!(vault && (vault.pk || vault.written));
// Upload the backup (encrypted here). If it fails it's marked, and tried again later.
let vaultBusy = null;
async function pushVault() {
  if (!vault || !me) return false;
  if (vaultBusy) return vaultBusy;
  vaultBusy = (async () => {
    try {
      const keep = Object.fromEntries(Object.entries(friends).filter(([, f]) => !f.temp));
      const data = await sealBox(vault.aes, { name: me.name, friends: keep, groups: typeof groups === 'object' ? groups : {} }, 'data');
      const r = await vaultApi({ k: vault.k, auth: vault.auth, vault: { v: 1, priv: vault.priv, data } });
      if (r.status === 410) checkLogin(true); // this user was deleted, or moved to a new passkey, on another device
      if (!r.ok) throw new Error('vault ' + r.status);
      vault.at = Date.now(); vault.dirty = false;
    } catch (e) { vault.dirty = true; }
    await idb.set('vault', vault).catch(() => {});
    return !vault.dirty;
  })();
  try { return await vaultBusy; } finally { vaultBusy = null; }
}
let vaultTimer = 0;
function vaultSoon() { if (!vault) return; vault.dirty = true; clearTimeout(vaultTimer); vaultTimer = setTimeout(pushVault, 3000); }
window.addEventListener('online', () => { if (vault && vault.dirty) pushVault(); });
setInterval(() => { if (vault && vault.dirty && !document.hidden) pushVault(); }, 2 * 60 * 1000);
// "I already use Drop": the same user back, from the passkey (raw bytes) or a written key (text)
async function restoreFrom(input, pk = null) {
  const raw = input instanceof Uint8Array ? input : keyBytes(input);
  if (!raw) throw new Error('A written key has 32 letters and digits, like ABCD-EFGH-…');
  const { k, auth, aes } = await vaultKeys(raw);
  let r;
  try { r = await fetch('/api/vault?k=' + k, { cache: 'no-store' }); } catch (e) { throw new Error("You're offline. Connect to the internet, then try again."); }
  if (r.status === 404) throw new Error(pk ? 'That passkey belongs to a Drop user that was deleted or replaced. Pick another, or start new.' : 'No Drop user has this key. Check it, letter by letter.');
  if (!r.ok) throw new Error("Couldn't reach Drop. Try again in a moment.");
  const v = (await r.json()).vault;
  let jwk, data;
  try { jwk = await openBox(aes, v.priv, 'priv'); data = await openBox(aes, v.data, 'data'); }
  catch (e) { throw new Error("That device key doesn't open this backup."); }
  await setIdentity(jwk, cleanName(data.name) || 'My device');
  friends = data.friends && typeof data.friends === 'object' ? data.friends : {};
  for (const f of Object.values(friends)) delete f.temp;
  await idb.set('friends', friends);
  groups = data.groups && typeof data.groups === 'object' ? data.groups : {};
  await idb.set('groups', groups);
  vault = { k, auth, aes, priv: v.priv, at: v.at || Date.now(), dirty: false, pk, written: !pk };
  await idb.set('vault', vault);
}
// The same user under a new device key (a new passkey, or a written key); the old one stops working
async function renewVault(raw, pk, written = false) {
  const old = vault;
  const jwk = await openBox(old.aes, old.priv, 'priv');
  await newVault(jwk, raw, pk, written);
  if (!vault.dirty) { // the server logs out every browser still on the old key
    vaultApi({ k: old.k, auth: old.auth, del: true }).then(nudgeLogins).catch(() => {});
    logins = null; checkLogin(true);
  }
  if (old.pk && old.pk !== pk) forgetPasskey(old.pk);
}
// Users from before device keys: their private key can't be copied out, so they get a new key pair.
// Each friend is told the new key (sealed with the old one, live and in the mailbox), and moves us
// over to it by themselves: friendships carry on.
async function upgradeIdentity(raw, pk, written = false) {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const newPub = b64u(new Uint8Array([4, ...unb64u(jwk.x), ...unb64u(jwk.y)]));
  for (const f of Object.values(friends).filter(f => f.confirmed && !f.temp)) {
    try {
      const env = await seal(f, { t: 'rekey', pub: newPub, name: me.name });
      if (relayUp) client.publish(TOPIC(f.id), JSON.stringify(env));
      await fetch('/api/mailbox', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ to: f.id, from: me.id, env }) });
    } catch (e) { /* they'll be told by the next friend code instead */ }
  }
  await setIdentity(jwk, me.name);
  await newVault(jwk, raw, pk, written);
}
// A friend moved to a new key pair (they made their device key)
async function rekeyFriend(f, msg) {
  if (typeof msg.pub !== 'string' || f.temp) return;
  const nid = await idOf(msg.pub);
  if (nid === f.id || nid === me.id) return;
  if (!friends[nid] || friends[nid].temp) friends[nid] = { ...f, id: nid, pub: msg.pub };
  delete friends[f.id]; keyCache.delete(f.id); keyCache.delete(nid);
  for (const g of Object.values(groups)) g.members = [...new Set(g.members.map(m => (m === f.id ? nid : m)))];
  await saveGroups(); await saveFriends();
  seen.delete(f.id);
  signal(friends[nid], { t: 'here', name: me.name });
  leavePushAddress(true); render();
}
// ---------------------------------------------------------------- where you're logged in
// Every browser with this same Drop user keeps a line on Drop's server (/api/logins), next to the
// backup: a random id, when it was last open, and its name ("iPhone · Safari") encrypted with the
// backup's key. Logging one out leaves a mark there; that browser finds it and wipes Drop from itself.
let login = null;                      // { sid, since }: this browser
let logins = null, loginsErr = '';     // the last list from the server, newest first
let loginsAt = 0, loginsBusy = null, loginsSkew = 0;
function deviceLabel() {
  const ua = navigator.userAgent;
  const dev = /iPhone/.test(ua) ? 'iPhone' : isIOS ? 'iPad' : isAndroid ? (/Mobile/.test(ua) ? 'Android phone' : 'Android tablet')
    : /Windows/.test(ua) ? 'Windows PC' : /Macintosh/.test(ua) ? 'Mac' : /CrOS/.test(ua) ? 'Chromebook' : /Linux/.test(ua) ? 'Linux PC' : 'Device';
  const br = /Edg(e|A|iOS)?\//.test(ua) ? 'Edge' : /OPR\/|OPT\//.test(ua) ? 'Opera' : /SamsungBrowser\//.test(ua) ? 'Samsung Internet'
    : /Firefox\/|FxiOS\//.test(ua) ? 'Firefox' : /Chrome\/|CriOS\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  return { dev, br: standalone() ? 'Drop app' : br };
}
async function loginApi(v, body) {
  const r = await fetch('/api/logins', { method: 'POST', cache: 'no-store', signal: AbortSignal.timeout ? AbortSignal.timeout(15000) : undefined,
    headers: { 'content-type': 'application/json' }, body: JSON.stringify({ k: v.k, auth: v.auth, ...body }) });
  if (!r.ok) throw new Error('logins ' + r.status);
  return r.json();
}
// Say "I'm logged in here", and get the list back (or learn that we've been logged out)
function checkLogin(force = false) {
  if (!vault || !me) return Promise.resolve(false);
  if (loginsBusy) return loginsBusy;
  if (!force && Date.now() - loginsAt < 60000) return Promise.resolve(true);
  const v = vault;
  loginsBusy = (async () => {
    try {
      if (!login) {
        login = await idb.get('login') || null;
        if (!login) { login = { sid: rand(12), since: Date.now() }; await idb.set('login', login); }
      }
      const box = await sealBox(v.aes, { ...deviceLabel(), since: login.since }, 'login');
      const r = await loginApi(v, { op: 'touch', sid: login.sid, box });
      if (vault !== v) return false; // a new passkey was saved meanwhile: ask again with that one (below)
      if (r.out) { await loggedOut(v); return false; }
      const list = [];
      for (const l of r.logins || []) {
        try { list.push({ sid: l.sid, seen: l.seen, ...await openBox(v.aes, l.box, 'login') }); } catch (e) { list.push({ sid: l.sid, seen: l.seen, dev: 'Unknown device', br: '' }); }
      }
      if (vault !== v) return false;
      logins = list; loginsErr = ''; loginsAt = Date.now(); loginsSkew = r.now - Date.now();
      return true;
    } catch (e) { loginsErr = navigator.onLine === false ? "You're offline, so this list may be out of date." : "Couldn't load your logins. Try again in a moment."; return false; }
  })();
  return loginsBusy.finally(() => { loginsBusy = null; renderLogins(); if (vault !== v) checkLogin(true); });
}
// Logged out from another device: wipe this browser. Another tab may have done that already (or moved
// to a new passkey), so look at what's stored now and wipe only if it's still the login that ended.
async function loggedOut(v) {
  const [l, now] = await Promise.all([idb.get('login'), idb.get('vault')]);
  if (l && now && l.sid === login.sid && now.k === v.k) {
    await wipeLocal();
    try { sessionStorage.setItem('drop-out', '1'); } catch (e) {}
  }
  location.reload();
}
// Tell our other browsers to look now. It says nothing else, and nobody can log us out with it: only
// the server's mark does that.
let nudgedAt = 0;
function nudgeLogins() { if (relayUp) client.publish(TOPIC(me.id), JSON.stringify({ v: 1, f: me.id, c: 'logins' })); }
function onLoginNudge() {
  if (Date.now() - nudgedAt < 5000) return;
  nudgedAt = Date.now(); setTimeout(() => checkLogin(true), 500);
}
window.addEventListener('online', () => checkLogin(true));
document.addEventListener('visibilitychange', () => { if (!document.hidden) checkLogin(); });
setInterval(() => { if (!document.hidden) checkLogin(); }, 5 * 60 * 1000);

// Wipe Drop from this browser (friends, files, settings). The vault on the site is left alone.
async function wipeLocal() {
  try { const reg = await navigator.serviceWorker.getRegistration(), sub = reg && await reg.pushManager.getSubscription(); if (sub) await sub.unsubscribe(); } catch (e) {}
  try { await (await navigator.storage.getDirectory()).removeEntry('drop', { recursive: true }); } catch (e) {}
  try { for (const k of Object.keys(localStorage)) if (k.startsWith('drop-')) localStorage.removeItem(k); } catch (e) {}
  await idb.clear();
}
// The key, shown once: Done only after "I've saved it"
function showDeviceKey(text, first) {
  const sh = $('keySheet');
  $('keyText').textContent = text;
  $('keyLead').textContent = first ? 'Your written key' : 'Your new written key';
  $('keyOk').checked = false; $('keyDone').disabled = true;
  if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
  return new Promise(res => { $('keyDone').onclick = () => { sh.close(); res(); }; });
}
$('keySheet').addEventListener('cancel', e => e.preventDefault()); // no closing it by accident
$('keyOk').addEventListener('change', e => { $('keyDone').disabled = !e.target.checked; });
$('keyCopy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($('keyText').textContent); toast('Device key copied. Paste it somewhere safe, like a password manager.'); }
  catch (e) { toast("Couldn't copy. Write it down instead."); }
});
$('keySave').addEventListener('click', () => {
  const body = `Drop device key for ${me ? me.name : 'my device'}\n\n${$('keyText').textContent}\n\nOpen Drop in any browser, tap "I already use Drop", and type this key to get the same you back, friends and all.\nKeep it private: whoever has it can be you on Drop.\n`;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([body], { type: 'text/plain' }));
  a.download = 'Drop device key.txt';
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
});
// Built-in browsers of other apps (Instagram, Facebook, Gmail on iPhone, ...) keep their own storage,
// and often throw it away: a Drop user made there is lost. Send people to their real browser.
const inAppBrowser = () => /FBAN|FBAV|FB_IAB|Instagram|LinkedInApp|Snapchat|Line\/|MicroMessenger|Twitter|GSA\/|; wv\)/.test(navigator.userAgent);
// Temporary contacts (a one-time link, someone nearby) live only in memory: never written down
const saveFriends = () => { vaultSoon(); appNames(); return idb.set('friends', Object.fromEntries(Object.entries(friends).filter(([, f]) => !f.temp))); };
const cleanName = s => String(s || '').replace(/[\u0000-\u001f]/g, '').trim().slice(0, 40);
const idOf = async pubB64 => b64u(await crypto.subtle.digest('SHA-256', unb64u(pubB64))).slice(0, 16);

// The shared secret with one friend: ECDH, then HKDF into separate keys for each use
async function pairKeys(fid, pubB64) {
  const cached = keyCache.get(fid);
  if (cached && cached.pub === pubB64) return cached;
  const pub = await crypto.subtle.importKey('raw', unb64u(pubB64), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, me.priv, 256);
  const hk = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey', 'deriveBits']);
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
    nearKey = ''; joinNearby(); listenForFinds();
    announce(); render();
  });
  client.on('close', () => { relayUp = false; render(); });
  client.on('offline', () => { relayUp = false; render(); });
  client.on('message', (topic, payload) => (topic.startsWith('pr-drop/near/') ? onNear(payload) : topic.startsWith('pr-drop/find/') ? onFind(payload) : onRelay(payload)).catch(() => {}));
}

// A key that can only say "I am here" from one phone to another: all the Drop app's location
// service is given (see "WITH DROP CLOSED"). It can't read or send anything else.
// LOCKEY-START
async function locKeyBits(k, from, to) {
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: k.salt, info: new TextEncoder().encode(`pr-drop/loc/v1|${from}>${to}`) }, k.hk, 256));
}
// What such a message may be, whatever else is in it: a position, a stop, or a mailbox note of either
function locOnly(m) {
  if (!m || typeof m !== 'object' || typeof m.mid !== 'string' || typeof m.ts !== 'number') return null;
  const base = { ts: m.ts, mid: m.mid };
  if (m.t === 'loc') return { ...base, t: 'loc', sid: m.sid, until: m.until, lat: m.lat, lon: m.lon, acc: m.acc, at: m.at, paused: m.paused === true };
  if (m.t === 'locStop') return { ...base, t: 'locStop', sid: m.sid };
  if (m.t === 'locnote' && (m.loc === null || typeof m.loc === 'object')) return { ...base, t: 'locnote', loc: m.loc };
  return null;
}
// LOCKEY-END

// Encrypt a message for one friend and publish it to their inbox
async function signal(f, msg, withPub = false) {
  if (!relayUp) return false;
  client.publish(TOPIC(f.id), JSON.stringify(await seal(f, msg, withPub)));
  return true;
}
// Encrypt a message so only friend f can read it (and knows it came from us)
async function seal(f, msg, withPub = false, loc = false) {
  const k = await pairKeys(f.id, f.pub);
  const key = loc ? await crypto.subtle.importKey('raw', await locKeyBits(k, me.id, f.id), 'AES-GCM', false, ['encrypt']) : k.sig;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  if (['here', 'hereAck', 'welcome'].includes(msg.t)) msg = { ...msg, push: myPush }; // so they can ping us later
  const body = enc.encode(JSON.stringify({ ...msg, ts: Date.now(), mid: rand(9) }));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(`${me.id}>${f.id}`) }, key, body);
  const env = { v: 1, f: me.id, n: b64u(iv), c: b64u(ct), ...(loc ? { s: 'loc' } : {}) };
  if (withPub) env.k = me.pub;
  return env;
}
// The mailbox (/api/mailbox): leave our push address (or "none") for each friend, encrypted for
// them alone, so they can ping us even if their Drop was closed when we turned notifications on.
let leftFor = '';
async function leavePushAddress(force = false) {
  if (!me) return;
  const fs = Object.values(friends).filter(f => f.confirmed && !f.temp);
  const sig = JSON.stringify([myPush, fs.map(f => [f.id, noteFor(f.id)]).sort()]);
  if (!force && sig === leftFor) return;
  leftFor = sig;
  for (const f of fs) {
    try {
      // one note per friend: our push address, plus files queued for them and reactions we sent
      const env = await seal(f, { t: 'pushaddr', push: myPush, ...noteFor(f.id) });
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
  inboxCollect(); // and files friends left on Drop's server (send and forget)
}
setInterval(() => { if (!document.hidden) collectMailbox(); }, 5 * 60 * 1000);

async function onRelay(payload) {
  let env;
  try { env = JSON.parse(dec.decode(payload)); } catch (e) { return; }
  if (!env || env.v !== 1 || typeof env.f !== 'string' || typeof env.c !== 'string') return;
  if (env.f === me.id) { if (env.c === 'logins') onLoginNudge(); return; } // from one of our own browsers
  let f = friends[env.f];
  let pub = f && f.pub;
  if (!f) {
    // Only a "hello" from someone with our code (on screen now) or a link we shared may come from a stranger
    const near = nearOn() && nearby.has(env.f), byId = hunt || idAsked.has(env.f) || finders.has(env.f); // Drop ID: a search or request under way
    if ((!invite && !liveLinks().length && !liveShares().length && !near && !byId) || typeof env.k !== 'string' || (await idOf(env.k)) !== env.f) return;
    if (near && nearby.get(env.f).pub !== env.k) return;
    pub = env.k;
  }
  let msg;
  try {
    const k = await pairKeys(env.f, pub);
    const loc = env.s === 'loc'; // from the location service in their Drop app
    if (loc && !f) return;
    const key = loc ? await crypto.subtle.importKey('raw', await locKeyBits(k, env.f, me.id), 'AES-GCM', false, ['decrypt']) : k.sig;
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(env.n), additionalData: enc.encode(`${env.f}>${me.id}`) }, key, unb64u(env.c));
    msg = JSON.parse(dec.decode(pt));
    if (loc && !(msg = locOnly(msg))) return;
  } catch (e) { return; } // not for us, or tampered with
  const stored = msg.t === 'pushaddr' || msg.t === 'rekey' || msg.t === 'locnote'; // left in the mailbox earlier: may be days old, that's fine
  if ((!stored && Math.abs(Date.now() - msg.ts) > MAX_AGE) || seenMids.has(msg.mid)) return;
  seenMids.set(msg.mid, Date.now());
  if (seenMids.size > 2000) for (const [m, t] of seenMids) if (Date.now() - t > MAX_AGE) seenMids.delete(m);

  // Drop ID: the answer to our search, a request from someone who found us, or their answer to ours
  if (msg.t === 'found') {
    if (hunt && msg.q === hunt.q && (await dropIdOf(pub)) === hunt.id) hunt.done({ id: env.f, pub, name: cleanName(msg.name) || 'Someone' });
    return;
  }
  if ((!f || f.temp) && (msg.t === 'idask' || msg.t === 'welcome' || msg.t === 'befriendNo')) {
    const asked = idAsked.get(env.f);
    if (msg.t === 'idask' && !asked) { await gotIdAsk(env.f, pub, msg.name); return; }
    if (asked) {
      idAsked.delete(env.f);
      if (msg.t === 'befriendNo') { toast(`${asked.name} didn't add you as a friend.`); return; }
      requests.delete(env.f);
      f = friends[env.f] = { id: env.f, name: cleanName(msg.name) || asked.name, pub, confirmed: false, added: Date.now() }; // the switch below confirms and saves them
      if (addSheet.open) closeAdd();
    }
  }

  // Someone we only know for now (they were nearby, or used a one-time link) scanned our code: treat
  // them like anyone new, so they're saved as a friend (or as our device) instead of staying temporary
  if (f && f.temp && msg.t === 'hello') f = null;
  if (!f) { // a stranger: a valid hello for the code on screen or a link we shared, a one-time link, or someone nearby
    if (msg.t === 'get') { // they opened our one-time link
      const s = shares.get(msg.token);
      if (!s || s.used || s.until < Date.now()) return;
      const tf = friends[env.f] = { id: env.f, name: cleanName(msg.name) || 'Someone', pub, confirmed: true, temp: true, added: Date.now() };
      seen.set(tf.id, Date.now());
      return giveShare(s, tf);
    }
    if (msg.t === 'offer' && nearOn() && nearby.has(env.f)) { // someone nearby wants to send us files: ask first
      const n = nearby.get(env.f);
      const tf = friends[env.f] = { id: env.f, name: cleanName(n.name) || 'Someone nearby', pub, confirmed: true, temp: true, near: true, emoji: n.emoji, added: Date.now() };
      seen.set(tf.id, Date.now());
      onOffer(tf, msg); render();
      return;
    }
    if (msg.t === 'befriend' && nearOn() && nearby.has(env.f)) { gotNearRequest(env.f, pub, msg.name); return; }
    if (msg.t !== 'hello') return;
    const link = liveLinks().find(l => l.token === msg.token);
    if (link) { // from a shared link: ask before adding (the link may have been forwarded)
      if (!requests.has(env.f)) { requests.set(env.f, { id: env.f, name: cleanName(msg.name) || 'Someone', pub, token: link.token }); buzz(); render();
        notice('req-' + link.token + env.f, env.f, 'userplus', 'Wants to be your friend', 'home', cleanName(msg.name) || 'Someone'); }
      return;
    }
    if (!invite || msg.token !== invite.token || Date.now() > invite.until) return;
    f = friends[env.f] = { id: env.f, name: cleanName(msg.name) || 'Friend', pub, confirmed: true, added: Date.now(),
      ...(invite.mine && msg.mine ? { mine: true } : {}) }; // "link my other device": both sides mark it
    await saveFriends();
    await signal(f, { t: 'welcome', name: me.name });
    leavePushAddress();
    seen.set(f.id, Date.now());
    toast(f.mine ? `${f.name} is linked as one of your devices.` : `${f.name} added as a friend.`);
    closeAdd(); render();
    return;
  }
  if (msg.t === 'rekey') { await rekeyFriend(f, msg); return; }
  if (!stored) seen.set(f.id, Date.now()); // a stored address says nothing about them being online now
  if (msg.name && cleanName(msg.name) && cleanName(msg.name) !== f.name) { f.name = cleanName(msg.name); saveFriends(); }
  if ('push' in msg && (msg.ts || 0) >= (f.pushAt || 0)) { // their push address (or null: notifications off), newest wins
    const p = validPush(msg.push);
    f.pushAt = msg.ts || Date.now();
    if (JSON.stringify(p) !== JSON.stringify(f.push || null)) { if (p) f.push = p; else delete f.push; saveFriends(); render(); }
  }
  if (msg.queued !== undefined) noteQueued(f, msg.queued);
  if (Array.isArray(msg.asks)) for (const a of msg.asks.slice(-10)) gotAsk(f, a, true);
  if (Array.isArray(msg.reacts)) for (const r of msg.reacts.slice(-20)) gotReaction(f, r, true);
  if (stored && msg.loc !== undefined) gotLocNote(f, msg.loc, msg.ts); // share my location (see that section)
  if (stored) return;
  switch (msg.t) {
    case 'get': { const s = shares.get(msg.token); if (s && !s.used && s.until > Date.now()) giveShare(s, f); break; }
    case 'react': gotReaction(f, msg, false); break;
    case 'ask': gotAsk(f, msg, false); break;
    case 'askx': case 'askno': askClosed(f, msg); break;
    case 'hello': // a friend we already have scanned our code again (they may have lost us)
      if (invite && msg.token === invite.token) {
        if (invite.mine && msg.mine && !f.mine) { f.mine = true; await saveFriends(); toast(`${nameOf(f)} is linked as one of your devices.`); }
        closeAdd();
      }
      if (!f.confirmed) { f.confirmed = true; await saveFriends(); }
      await signal(f, { t: 'welcome', name: me.name });
      break;
    case 'idask': // we both asked by Drop ID, or they lost us: we're friends
      if (!f.confirmed) { f.confirmed = true; delete f.hello; await saveFriends(); toast(`${f.name} added as a friend.`); leavePushAddress(); }
      await signal(f, { t: 'welcome', name: me.name }, true);
      break;
    case 'befriend': // a friend request from someone nearby
      if (f.temp) { if (nearOn() && nearby.has(f.id)) gotNearRequest(f.id, f.pub, msg.name); break; }
      if (!f.confirmed && !(f.hello && f.hello.near)) break;
      if (!f.confirmed) { f.confirmed = true; delete f.hello; await saveFriends(); toast(`${f.name} added as a friend.`); leavePushAddress(); } // we both asked
      await signal(f, { t: 'welcome', name: me.name }); // or they lost us: we're friends already
      break;
    case 'befriendNo':
      if (!f.confirmed && f.hello && f.hello.near) { delete friends[f.id]; await saveFriends(); toast(`${f.name} didn't add you as a friend.`); }
      break;
    case 'welcome':
      if (!f.confirmed) { f.confirmed = true; delete f.hello; await saveFriends(); toast(`${f.name} added as a friend.`); leavePushAddress(); }
      break;
    case 'here': signal(f, { t: 'hereAck', name: me.name }); retryWaiting(f.id); break;
    case 'hereAck': retryWaiting(f.id); break;
    case 'bye':
      locEnd(f.id, true); // share my location: stop first
      delete friends[f.id]; await saveFriends(); toast(`${f.name} removed you as a friend.`);
      notice('bye-' + msg.mid, f.id, 'alert', 'Removed you as a friend', 'home', nameOf(f)); break;
    case 'offer': onOffer(f, msg); break;
    case 'answer': onAnswer(f, msg); break;
    case 'delivered': { const x = xfers.get(msg.xid); if (x && x.dir === 'out' && x.state !== 'done') { closePc(x); setState(x, 'done', 'Delivered and checked.'); } break; }
    case 'decline': { const x = xfers.get(msg.xid); if (x && x.dir === 'out') { setState(x, 'declined'); closePc(x); } break; }
    case 'cancel': { const x = xfers.get(msg.xid); if (x) { setState(x, 'cancelled'); closePc(x); dropFiles(x); } break; }
    case 'loc': gotLoc(f, msg); break;         // share my location (see that section)
    case 'locStop': gotLocStop(f, msg); break;
    case 'inbox': inboxCollect(); break;                // send and forget: they left files on Drop's server
    case 'collected': inboxCollected(f, msg); break;   // ...and we collected what they left
  }
  render();
}

// Presence: tell friends we're here (they answer), and again every 25 s while open
function announce() {
  if (!relayUp || document.hidden) return;
  for (const f of Object.values(friends)) {
    if (f.temp) continue;
    if (!f.confirmed && f.hello) { // we used their code or link: ask again until they accept
      if (f.hello.until > Date.now()) signal(f, f.hello.near ? { t: 'befriend', name: me.name } : { t: 'hello', token: f.hello.token, name: me.name }, true);
      continue;
    }
    signal(f, { t: 'here', name: me.name });
  }
  askAgain(); // friend requests by Drop ID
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
// Short on purpose (#a=key.token.expiry.mine.name): a shorter link makes a QR code with fewer,
// bigger dots, which cameras read much more easily. The device id is worked out from the key.
const inviteUrl = (token = invite.token, until) => `${location.origin}/#a=` +
  [me.pub, token, until ? until.toString(36) : '', invite && invite.mine && !until ? '1' : '', encodeURIComponent(me.name)].join('.');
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
  if (r.token) for (const [id, o] of requests) if (o.token === r.token) requests.delete(id);
  await saveLinks();
  if ((r.near || r.byId) && !yes) { // tell them, so they stop asking; and don't ask us again this time
    (r.byId ? idIgnored : nearIgnored).add(r.id);
    signal({ id: r.id, pub: r.pub }, { t: 'befriendNo', name: me.name }, true).catch(() => {});
  }
  if (yes) {
    const f = friends[r.id] = { id: r.id, name: r.name, pub: r.pub, confirmed: true, added: Date.now() };
    keyCache.delete(r.id);
    await saveFriends();
    await signal(f, { t: 'welcome', name: me.name }, !!r.byId); // by ID: they haven't saved us yet, so our key goes along
    seen.set(f.id, Date.now());
    toast(`${f.name} added as a friend.`);
    leavePushAddress();
  }
  render();
}

// Friend requests to people nearby (same Wi-Fi): they see a request with the safety code and say yes or no
const nearIgnored = new Set();
async function gotNearRequest(id, pub, name) {
  if (requests.has(id) || nearIgnored.has(id)) return;
  const n = nearby.get(id);
  const r = { id, name: cleanName(name) || (n && n.name) || 'Someone nearby', pub, near: true };
  r.code = await safetyCode(r);
  requests.set(id, r); buzz(); render();
  toast(`${r.name} (nearby) wants to be your friend.`);
  notice('near-' + id + '-' + Date.now(), id, 'userplus', 'Nearby, wants to be your friend', 'home', r.name);
}
async function askNearby(n) {
  const cur = friends[n.id];
  if (cur && cur.confirmed && !cur.temp) { toast(`${nameOf(cur)} is already a friend.`); return; }
  if (requests.has(n.id)) { answerRequest(requests.get(n.id), true); return; } // they asked us first: that's a yes
  const f = friends[n.id] = { id: n.id, name: n.name, pub: n.pub, confirmed: false, added: Date.now(),
    hello: { token: 'near', until: Date.now() + 10 * 60 * 1000, near: true } };
  keyCache.delete(n.id);
  await saveFriends(); render(); renderAddNear();
  const ok = await signal(f, { t: 'befriend', name: me.name }, true);
  const code = await safetyCode(f);
  toast(ok ? `Request sent to ${f.name}. Their screen shows the safety code ${code}.` : "You're offline. The request goes out when you're back online.");
}
function renderAddNear() {
  const box = $('addNearList'); if (!box) return;
  const list = nearOn() ? nearList() : [];
  $('addNear').hidden = !list.length;
  box.textContent = '';
  for (const n of list) {
    const row = el('div', 'lrow near-add');
    const a = el('span', 'avatar near'); a.textContent = n.name.trim().charAt(0).toUpperCase() || '?';
    const who = el('div', 'who'); who.append(el('b', '', n.name), el('small', '', 'Nearby, on your Wi-Fi'));
    const pend = friends[n.id] && !friends[n.id].confirmed;
    const b = el('button', 'btn small', pend ? 'Requested' : 'Add'); b.type = 'button'; b.disabled = !!pend;
    b.addEventListener('click', () => { tap(); askNearby(n); });
    row.append(a, who, b); box.append(row);
  }
}

// ================================================================ DROP ID (find someone who's online)
// Every user has a short Drop ID (K7QM-4XT9-2BHD), worked out from their public key. Nothing keeps a
// list of them: a search is a live question over the relay, and only that person's own Drop, open on
// screen right now, can answer it. If it's closed, nobody answers and the search finds no one.
//  - The question goes to a topic made from a hash of the ID. It carries the asker's public key and
//    no name. The relay passes messages on and keeps none (we never ask it to).
//  - The answer (their name) is encrypted for the asker, and counts only if the key it came with
//    really gives that ID, so nobody else can answer for them.
//  - A request then goes the same way, and they accept after checking the safety code. Searches and
//    requests are kept in memory only, on both sides; saving starts when they accept.
// Hooks elsewhere: connectRelay (listen), onRelay (found / idask / welcome / befriendNo), announce
// (ask again until they answer), answerRequest and render (the request card), start (setup's note).
const ID_CHARS = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // no I, L, O or U: easy to read out and type
const FIND_WAIT = 8000, ASK_LIFE = 10 * 60 * 1000;
const findable = () => pref('findable', true);
let myDropId = '', findOn = '';
let hunt = null;               // our search now: { id, q, done }
const idAsked = new Map();     // people we asked, waiting for their yes: id -> { id, pub, name, until }
const finders = new Map();     // people who just found us, so may ask: id -> until
const idIgnored = new Set();   // people we said no to: they don't find us again until Drop is reopened
let findTimes = [];            // when we answered searches lately (a limit against flooding)
async function dropIdOf(pub) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('pr-drop-id|' + pub)));
  let bits = 0, n = 0, out = '';
  for (const b of h) {
    bits = (bits << 8) | b; n += 8;
    while (n >= 5 && out.length < 12) { n -= 5; out += ID_CHARS[(bits >> n) & 31]; }
    bits &= (1 << n) - 1;
    if (out.length === 12) break;
  }
  return out;
}
const showId = id => id.replace(/(.{4})(?=.)/g, '$1-');
// The Drop ID in what someone typed or pasted (also inside a longer message), or null
function parseDropId(text) {
  const clean = s => { s = s.replace(/[\s-]/g, '').toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1'); return s.length === 12 && [...s].every(c => ID_CHARS.includes(c)) ? s : null; };
  const t = String(text || '').trim(), m = /(?:^|[^A-Za-z0-9-])([A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4})(?![A-Za-z0-9-])/.exec(t);
  return clean(t) || (m && clean(m[1])) || null;
}
const findTopic = async id => 'pr-drop/find/' + b64u(await crypto.subtle.digest('SHA-256', enc.encode('pr-drop-find|' + id))).slice(0, 32);
async function listenForFinds() {
  if (!myDropId) myDropId = await dropIdOf(me.pub);
  if (!findOn) findOn = await findTopic(myDropId);
  if (relayUp && findable()) client.subscribe(findOn);
}
// Someone is looking for our ID: answer them alone, if we're here and want to be found
async function onFind(payload) {
  let m; try { m = JSON.parse(dec.decode(payload)); } catch (e) { return; }
  if (!m || m.v !== 1 || typeof m.id !== 'string' || typeof m.pub !== 'string' || typeof m.q !== 'string' || m.q.length > 40) return;
  if (!findable() || document.hidden || m.id === me.id || idIgnored.has(m.id) || Math.abs(Date.now() - (m.ts || 0)) > MAX_AGE) return;
  findTimes = findTimes.filter(t => Date.now() - t < 60000);
  if (findTimes.length >= 40) return;
  findTimes.push(Date.now());
  if ((await idOf(m.pub)) !== m.id) return;
  finders.set(m.id, Date.now() + ASK_LIFE);
  if (finders.size > 200) finders.delete(finders.keys().next().value);
  await signal({ id: m.id, pub: m.pub }, { t: 'found', q: m.q, name: me.name }, true);
}
// Look for an ID. Gives { id, pub, name }, or null when nobody answered (their Drop isn't open).
async function findUser(id) {
  const h = hunt = { id, q: rand(9), done: null }, topic = await findTopic(id);
  const answer = new Promise(res => { h.done = res; });
  for (const wait of [0, 2500, 5000]) setTimeout(() => { // the relay gives no receipts: ask three times
    if (hunt === h && relayUp) client.publish(topic, JSON.stringify({ v: 1, q: h.q, id: me.id, pub: me.pub, ts: Date.now() }));
  }, wait);
  const got = await Promise.race([answer, sleep(FIND_WAIT).then(() => null)]);
  if (hunt === h) hunt = null;
  return got;
}
async function askById(p) {
  const r = requests.get(p.id);
  if (r) { await answerRequest(r, true); return true; } // they asked us first: that's a yes
  idAsked.set(p.id, { id: p.id, pub: p.pub, name: p.name, until: Date.now() + ASK_LIFE });
  return signal(p, { t: 'idask', name: me.name }, true);
}
function askAgain() { // with announce(): every 25 s while we're here, and when we come back
  for (const [id, p] of idAsked) if (p.until < Date.now()) idAsked.delete(id); else signal(p, { t: 'idask', name: me.name }, true);
  let gone = false;
  for (const [id, r] of requests) if (r.byId && r.until < Date.now()) { requests.delete(id); gone = true; } // they stopped asking
  if (gone) render();
}
async function gotIdAsk(id, pub, name) {
  if (idIgnored.has(id) || !((finders.get(id) || 0) > Date.now())) return;
  finders.set(id, Date.now() + ASK_LIFE);
  const cur = requests.get(id);
  if (cur) { if (cur.byId) cur.until = Date.now() + ASK_LIFE; return; }
  const r = { id, name: cleanName(name) || 'Someone', pub, byId: true, until: Date.now() + ASK_LIFE };
  requests.set(id, r); r.code = await safetyCode(r);
  friendsSig = ''; buzz(); render();
  toast(`${r.name} found you by your Drop ID and wants to be your friend.`);
}
// ---- the box in Add a friend: a link, or a Drop ID
let findRun = 0;
function findSay(text) { $('findMsg').hidden = !text; $('findMsg').textContent = text || ''; }
function findReset() { findRun++; hunt = null; $('findText').value = ''; $('findBtn').disabled = false; $('findList').textContent = ''; findSay(''); }
async function findGo(text) {
  text = String(text || '').trim();
  $('findList').textContent = '';
  if (!text) { findSay('Paste a link, or type a Drop ID.'); return; }
  if (parseInvite(text) || parseGet(text)) { findReset(); scanUse(text); return; }
  const id = parseDropId(text);
  if (!id) { findSay(/^https?:/i.test(text) ? "That link isn't a friend link. Ask them to tap Share a link again." : 'A Drop ID has 12 letters and numbers, like K7QM-4XT9-2BHD.'); return; }
  if (id === myDropId) { findSay("That's your own Drop ID. Send it to a friend, so they can find you."); return; }
  if (!relayUp) { findSay("You're offline. Connect to the internet, then search again."); return; }
  const run = ++findRun, b = $('findBtn');
  b.disabled = true; findSay('Searching\u2026');
  const p = await findUser(id).catch(() => null);
  if (run !== findRun) return; // closed, or searched again
  b.disabled = false;
  if (!p) { findSay('No user found. Check the ID, and ask them to have Drop open right now.'); return; }
  findSay('');
  const row = el('div', 'lrow near-add'), a = el('span', 'avatar near', p.name.trim().charAt(0).toUpperCase() || '?'), who = el('div', 'who');
  who.append(el('b', '', p.name), el('small', '', 'Online now'));
  const cur = friends[p.id], friend = cur && cur.confirmed && !cur.temp;
  const send = el('button', 'btn small', friend ? 'Friends' : idAsked.has(p.id) ? 'Requested' : 'Send request');
  send.type = 'button'; send.disabled = friend || idAsked.has(p.id);
  send.addEventListener('click', async () => {
    tap(); send.disabled = true;
    const ok = await askById(p).catch(() => false);
    if (friends[p.id] && friends[p.id].confirmed && !friends[p.id].temp) { closeAdd(); return; }
    if (!ok) { idAsked.delete(p.id); send.disabled = false; findSay("Couldn't send it: you're offline. Try again."); return; }
    send.textContent = 'Requested';
    findSay(`Their screen shows the safety code ${await safetyCode(p)}. Keep Drop open until they accept.`);
  });
  row.append(a, who, send); $('findList').replaceChildren(row);
  if (friend) { signal(cur, { t: 'idask', name: me.name }, true); findSay(`${nameOf(cur)} is already a friend.`); } // if they lost us, this asks them again
}
$('findForm').addEventListener('submit', e => { e.preventDefault(); tap(); $('findText').blur(); findGo($('findText').value); });
$('findPaste').addEventListener('click', async () => {
  tap();
  let t = '';
  try { t = await navigator.clipboard.readText(); } catch (e) { $('findText').focus(); findSay('Hold your finger on the box and choose Paste.'); return; }
  $('findText').value = t.trim().slice(0, 2000); findGo(t);
});
$('myIdCopy').addEventListener('click', async () => {
  tap(); if (!myDropId) return;
  try { await navigator.clipboard.writeText(showId(myDropId)); toast('Drop ID copied. Keep Drop open while they search for you.'); }
  catch (e) { toast(`Your Drop ID is ${showId(myDropId)}`); }
});
$('prefFindable').checked = findable();
$('prefFindable').addEventListener('change', e => { setPref('findable', e.target.checked); if (e.target.checked) listenForFinds(); });
// ================================================================ end of DROP ID

function parseInvite(text) {
  const a = /#a=([A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]+\.[0-9a-z]*\.1?\.[^\s#]*)/.exec(String(text || ''));
  if (a) {
    const [p, t, e, mine, ...rest] = a[1].split('.');
    let n = ''; try { n = decodeURIComponent(rest.join('.')); } catch (err) {}
    return { p, t, n, ...(e ? { e: parseInt(e, 36) } : {}), ...(mine ? { m: 1 } : {}) };
  }
  const m = /#add=([A-Za-z0-9_-]+)/.exec(String(text || '')); // older, longer links still work
  if (!m) return null;
  try {
    const o = JSON.parse(dec.decode(unb64u(m[1])));
    if (typeof o.i === 'string' && typeof o.p === 'string' && typeof o.t === 'string') return o;
  } catch (e) {}
  return null;
}

async function useInvite(o) {
  if (!o.i) o.i = await idOf(o.p);
  if (o.i === me.id) { toast("That's this phone's own code."); return; }
  if ((await idOf(o.p)) !== o.i) { toast("That code isn't valid."); return; }
  const had = friends[o.i];
  if (had && had.confirmed && !had.temp) {
    // Already saved here. Say hello anyway: if their side lost us (or only kept us for now), the
    // code on their screen adds us back. A "link my device" code also marks each other as ours.
    if (o.m && !had.mine) { had.mine = true; await saveFriends(); render(); }
    for (let i = 0; i < 20 && !relayUp; i++) await sleep(250);
    await signal(had, { t: 'hello', token: o.t, name: me.name, ...(o.m ? { mine: 1 } : {}) }, true);
    toast(o.m ? `${nameOf(had)} is linked as one of your devices.` : `${nameOf(had)} is already a friend.`);
    return;
  }
  const isLink = typeof o.e === 'number';
  if (isLink && o.e < Date.now()) { toast('That link has expired. Ask for a new one.'); return; }
  // Keep asking until they accept: a live code is good for 10 minutes, a shared link until it expires
  const f = friends[o.i] = { id: o.i, name: cleanName(o.n) || 'Friend', pub: o.p, confirmed: false, added: Date.now(),
    hello: { token: o.t, until: isLink ? o.e : Date.now() + 10 * 60 * 1000, link: isLink }, ...(o.m ? { mine: true } : {}) };
  await saveFriends();
  render();
  toast(isLink ? `Request sent to ${f.name}. You'll be added when they open Drop and accept.` : `Adding ${f.name}…`);
  for (let i = 0; i < 20 && !relayUp; i++) await sleep(250);
  await signal(f, { t: 'hello', token: o.t, name: me.name, ...(o.m ? { mine: 1 } : {}) }, true);
  if (!isLink) setTimeout(() => {
    if (friends[o.i] && !friends[o.i].confirmed) toast(`${f.name}'s phone didn't answer. Ask them to keep their code on screen, then scan it again.`);
  }, 15000);
}

// ---------------------------------------------------------------- transfers
const xfers = new Map(); // xid -> transfer
let wakeLock = null;
async function keepAwake() {
  const busy = [...xfers.values()].some(x => ['connecting', 'sending', 'receiving'].includes(x.state))
    || !!(locShares && locHere()) || !!lm; // sharing our location, or watching someone's on the map
  try {
    if (busy && !wakeLock && 'wakeLock' in navigator) { wakeLock = await navigator.wakeLock.request('screen'); wakeLock.addEventListener('release', () => { wakeLock = null; }); }
    else if (!busy && wakeLock) { await wakeLock.release(); wakeLock = null; }
  } catch (e) { /* not allowed right now */ }
}
function setState(x, s, note = '') {
  const was = x.state;
  x.state = s; x.note = note;
  if (was !== s) noticeXfer(x); // the bell
  if (['done', 'failed', 'declined', 'cancelled'].includes(s)) {
    if (!x.logged && !x.temp) { x.logged = true; logHistory(x).catch(() => {}); }
    if (x.queued) unqueue(x).catch(() => {});
    if (x.dir === 'in') partialDrop(x.xid).catch(() => {});
    if (x.temp) setTimeout(() => forgetTemp(x.fid), 4000);
    if (x.viaInbox) inboxSettled(x, s).catch(() => {}); // send and forget: the server copy goes
  }
  if (s === 'waiting' && x.dir === 'out' && !x.queued && !x.temp) enqueue(x).catch(() => {}); // they're away: keep it until they're back
  render(); keepAwake(); appBusy();
}
// A newer Android app than the one on this phone (web/android.json says which is newest): offered when
// Drop opens, at most once a day. Update leads to /app on the site, where it can be downloaded.
const appHere = () => (window.__app ? __app.version : isAndroid && locApp() ? 1 : 0); // 1: the first app, which opened Drop in Chrome
async function appUpdate() {
  const here = appHere(); if (!here) return;
  let v = 0;
  try { v = Number((await (await fetch('/android.json', { cache: 'no-store' })).json()).version) || 0; } catch (e) { return; }
  if (v <= here || Date.now() - pref('appAsked', 0) < 24 * 3600e3 || document.querySelector('dialog[open]')) return;
  if (here === 1) $('appText').textContent = 'The new Drop app runs by itself, without Chrome. ' + (backedUp() ? 'After updating, tap \u201cI already use Drop\u201d and pick your passkey: your friends come with you.'
    : 'First turn on backup in Settings here, or your friends won\u2019t come with you. Then update.') + ' Save any received files you want to keep before you do.';
  const d = $('appSheet'); if (d.showModal) d.showModal(); else d.setAttribute('open', '');
}
for (const id of ['appLater', 'appClose', 'appUpdate']) $(id).addEventListener('click', () => {
  setPref('appAsked', Date.now()); $('appSheet').close();
  if (id === 'appUpdate') location.href = '/app';
});
$('appSheet').addEventListener('cancel', () => setPref('appAsked', Date.now())); // the back button
// The Android app names friends in notifications while Drop itself is closed
function appNames() { if (window.__app) __app.names(Object.fromEntries(Object.values(friends).filter(f => !f.temp).map(f => [f.id, String(f.nick || f.name || '')]))); }
// Inside the Android app (mobile/android): it keeps files moving when Drop is left, while there are any
function appBusy() {
  if (!window.__app) return;
  const on = [...xfers.values()].filter(x => x.saving || ['connecting', 'sending', 'receiving'].includes(x.state));
  const x = on[0], f = x && friends[x.fid];
  __app.busy(on.length, !x ? '' : on.length > 1 ? `${on.length} transfers` : `${x.dir === 'out' ? 'Sending to' : 'Receiving from'} ${f ? nameOf(f) : 'a friend'}`);
}
addEventListener('drop-push', () => refreshPush()); // the app got a new push address
addEventListener('drop-shared', e => { if (me && e.detail && e.detail.length) chooseFriend(e.detail, 'share'); }); // the phone's Share menu
// Transfer history: who, what, how big, when. Only the record, never the files.
async function logHistory(x) {
  const list = (await idb.get('history')) || [];
  list.push({ xid: x.xid, dir: x.dir, fid: x.fid, who: nameOf(friends[x.fid]) || x.fromName || 'Someone', n: x.meta.length,
    first: (x.meta[0] || {}).name || '', total: x.total, state: x.state, at: Date.now() });
  await idb.set('history', list.slice(-300));
  histCache = list.slice(-300); renderHome();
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
  if (x.dir === 'in') checkpoint(x, true);
  // Still down after a bit: keep our own copy of what we're sending, so it can continue even if Drop is closed meanwhile
  if (x.dir === 'out' && !x.temp && !x.queued) setTimeout(() => { if (['lost', 'connecting', 'waiting'].includes(x.state)) enqueue(x).catch(() => {}); }, 15000);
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
  if (window.__app) return; // the Android app keeps going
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
async function startSend(f, fileList, extra = null) {
  try {
    const files = [...fileList];
    if (!files.length) return;
    // Appear and ask straight away; the formats are filled in afterwards (the receiver checks its own copy too)
    const x = { xid: rand(12), dir: 'out', fid: f.id, temp: !!f.temp, fromName: f.name, files, meta: files.map(fl => ({ name: fl.name, size: fl.size, type: fl.type, fmt: '',
      ...(fl.webkitRelativePath || fl.dropPath ? { path: String(fl.webkitRelativePath || fl.dropPath).slice(0, 400) } : {}) })),
      total: files.reduce((a, fl) => a + fl.size, 0), done: 0, chain: files.map(() => new Map()), at: Date.now(), speed: 0 };
    if (extra) Object.assign(x, extra); // ans: answering an ask; batch: part of a group send
    if (!extra || !extra.ans) { const a = Object.values(asksIn).find(q => q.fid === f.id && q.answering); if (a) { x.ans = a.rid; answeredAsk(a); } }
    xfers.set(x.xid, x);
    if (f.near) x.safety = await safetyCode(f); // both screens show it; the other side checks before accepting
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
  if (x.viaInbox || inboxUpIds.has(x.xid)) return inboxUpload(x); // going via Drop's server instead (send and forget)
  const f = friends[x.fid];
  if (!f) return setState(x, 'failed', 'No longer a friend.');
  closePc(x);
  setState(x, 'connecting', `Asking ${nameOf(f)}…`);
  const pc = x.pc = new RTCPeerConnection({ iceServers: await iceServers() });
  watchPc(x, pc);
  const ch = x.ch = pc.createDataChannel('drop', { ordered: true });
  ch.binaryType = 'arraybuffer';
  ch.bufferedAmountLowThreshold = LOW_WATER;
  ch.onopen = () => { if (x.ch === ch) manyGate(x, ch, () => pump(x, ch).catch(err => lost(x, 'Sending stopped: ' + err.message))); }; // many: a batch sends to a few at a time
  ch.onclose = () => { if (x.ch === ch && x.state !== 'done') lost(x); };
  ch.onmessage = e => { if (typeof e.data === 'string') { const m = JSON.parse(e.data); if (m.t === 'ok') { setState(x, 'done', 'Delivered and checked.'); setTimeout(() => closePc(x), 1500); } if (m.t === 'bad') { setState(x, 'failed', m.why || 'The other phone rejected a piece.'); closePc(x); } } };
  await pc.setLocalDescription(await pc.createOffer());
  await gather(pc);
  if (x.pc !== pc) return;
  const sent = await signal(f, { t: 'offer', xid: x.xid, sdp: pc.localDescription.sdp, files: x.meta, total: x.total, name: me.name, ...(x.ans ? { ans: x.ans } : {}) }, !!f.temp);
  if (!sent) return lost(x, 'Not connected to the internet.');
  x.askedAt = Date.now();
  if (!online(f.id) && !x.pinged && !f.temp) pingFor(x); // their Drop isn't open: ping now, don't wait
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
// Wait while the send queue is full. The browser fires bufferedamountlow the moment it drains, so the
// link never sits idle waiting for a timer (the slow timer is only a backstop).
function drained(ch) {
  if (ch.bufferedAmount <= HIGH_WATER) return null;
  return new Promise(res => {
    const done = () => { clearInterval(t); ch.removeEventListener('bufferedamountlow', done); ch.removeEventListener('close', done); res(); };
    const t = setInterval(() => { if (ch.readyState !== 'open' || ch.bufferedAmount <= LOW_WATER) done(); }, 250);
    ch.addEventListener('bufferedamountlow', done); ch.addEventListener('close', done);
  });
}
const quiet = pr => { pr.catch(() => {}); return pr; }; // a promise we may abandon (the link dropped)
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
    // Read the file in big blocks (one read per ~4 MB, the next one already on its way), and hash and
    // encrypt a group of pieces at once, while the previous group is going out. Each piece is still
    // its own AES-GCM message with its own nonce, sent in order, and the SHA-256 chain is unchanged.
    const blocks = new Map(); // first piece of the block -> its bytes
    const block = bs => {
      if (!blocks.has(bs)) blocks.set(bs, quiet(file.slice(bs * CHUNK, Math.min(file.size, (bs + PER_BLOCK) * CHUNK)).arrayBuffer()));
      return blocks.get(bs);
    };
    const prep = async g => {
      const bs = start + Math.floor((g - start) / PER_BLOCK) * PER_BLOCK;
      for (const k of blocks.keys()) if (k < bs) blocks.delete(k);
      const buf = await block(bs);
      if (bs + PER_BLOCK < n) block(bs + PER_BLOCK); // read ahead
      const out = [];
      for (let ci = g; ci < Math.min(n, g + GROUP); ci++) {
        const plain = new Uint8Array(buf, (ci - bs) * CHUNK, Math.min(file.size, (ci + 1) * CHUNK) - ci * CHUNK); // a view: no copy
        out.push({ ci, len: plain.byteLength,
          d: quiet(crypto.subtle.digest('SHA-256', plain)),
          ct: quiet(crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce(fi, ci), additionalData: aad(x.xid, fi, ci, n) }, key, plain)) });
      }
      return out;
    };
    let next = quiet(prep(start));
    for (let g = start; g < n; g += GROUP) {
      const group = await next;
      next = g + GROUP < n ? quiet(prep(g + GROUP)) : null;
      for (const pc of group) {
        if (ch.readyState !== 'open' || x.ch !== ch) return;
        remember(x.chain[fi], pc.ci, state);
        state = await chainFold(state, await pc.d);
        const ct = await pc.ct;
        const wait = drained(ch);
        if (wait) await wait;
        if (ch.readyState !== 'open' || x.ch !== ch) return;
        ch.send(ct);
        x.done += pc.len;
        const now = performance.now();
        if (now - tick.t > 700) { x.speed = (x.done - tick.b) / ((now - tick.t) / 1000); tick = { t: now, b: x.done }; render(); }
      }
    }
    ch.send(JSON.stringify({ t: 'end', fi, root: b64u(state) }));
  }
  ch.send(JSON.stringify({ t: 'fin' }));
  setState(x, 'sending', 'Finishing…');
}
// Each file's check is a running SHA-256 chain: state = SHA-256(state + SHA-256(piece)), starting
// from 32 zero bytes. It uses the same tiny memory for a 10 KB photo and a 100 GB video.
const CHAIN0 = new Uint8Array(32);
async function chainStep(state, plain) { return chainFold(state, await crypto.subtle.digest('SHA-256', plain)); }
async function chainFold(state, digest) { // the second half of a step, once SHA-256(piece) is known
  const both = new Uint8Array(64); both.set(state); both.set(new Uint8Array(digest), 32);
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

// ---- resuming after Drop was closed or the phone restarted
// A transfer that was cut off is written down every few seconds: which piece each file is at and
// the running check (the SHA-256 chain) up to there. When the sender comes back, the transfer
// carries on from that piece instead of starting again. Only the receiver needs this: the sender
// keeps its own copy of the files (see enqueue) and recomputes its side from them.
let ckAt = 0, ckBusy = false;
async function checkpoint(x, force = false) {
  if (x.dir !== 'in' || x.temp || !x.got || ckBusy) return;
  if (!['receiving', 'lost', 'connecting'].includes(x.state)) return;
  if (!force && Date.now() - ckAt < 3000) return;
  ckAt = Date.now(); ckBusy = true;
  try {
    const got = x.got.map(g => ({ ci: g.ci, st: b64u(g.state), ok: !!g.ok })); // taken now, so it matches what's already on disk
    try { await store.flush(x.xid + '-' + x.fi); } catch (e) { /* not open */ }
    const list = ((await idb.get('partial')) || []).filter(p => p.xid !== x.xid);
    list.push({ xid: x.xid, fid: x.fid, from: (friends[x.fid] || {}).name || x.fromName || 'Someone', meta: x.meta, total: x.total, at: x.at, got });
    await idb.set('partial', list.slice(-20));
  } catch (e) { /* resuming after a restart just won't be possible */ }
  finally { ckBusy = false; }
}
async function partialDrop(xid) {
  const list = (await idb.get('partial')) || [];
  if (list.some(p => p.xid === xid)) await idb.set('partial', list.filter(p => p.xid !== xid));
}
// On start: bring back the cut-off transfers whose pieces are still on disk. They wait, as "paused",
// and carry on by themselves when the sender reopens Drop and offers them again.
async function restorePartial(have) {
  const out = [];
  for (const p of ((await idb.get('partial')) || [])) {
    if (Date.now() - p.at > KEEP_RECEIVED || !friends[p.fid] || xfers.has(p.xid) || !Array.isArray(p.got) || p.got.length !== p.meta.length) continue;
    const got = [];
    for (let i = 0; i < p.meta.length; i++) {
      const g = p.got[i], name = p.xid + '-' + i;
      let ci = Math.max(0, g.ci | 0), ok = !!g.ok, state = CHAIN0;
      try { state = ci ? unb64u(g.st) : CHAIN0; if (state.length !== 32) throw 0; } catch (e) { ci = 0; ok = false; state = CHAIN0; }
      if (ci > 0 || ok) {
        let size = -1;
        try { if (have.has(name)) size = (await store.file(name, 'x', '')).size; } catch (e) {}
        const need = ok ? p.meta[i].size : Math.min(ci * CHUNK, p.meta[i].size);
        if (size < need) { ci = 0; ok = false; state = CHAIN0; } // not all on disk: this file starts over
      }
      got.push({ ci, state, ok });
    }
    const done = got.reduce((a, g, i) => a + (g.ok ? p.meta[i].size : Math.min(g.ci * CHUNK, p.meta[i].size)), 0);
    const fi = Math.max(0, got.findIndex(g => !g.ok));
    xfers.set(p.xid, { xid: p.xid, dir: 'in', fid: p.fid, fromName: p.from, meta: p.meta, total: p.total, done, got, fi, at: p.at, speed: 0,
      state: 'lost', note: `Paused. It continues when ${nameOf(friends[p.fid])} opens Drop again.` });
    out.push(p);
  }
  return out;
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
  if (manyMutedOffer(f, m)) return; // many: they declined all from this nearby sender
  const meta = m.files.slice(0, 5000).map(o => ({ name: cleanFile(o.name), size: Math.max(0, Number(o.size) || 0), type: String(o.type || '').slice(0, 100),
    fmt: String(o.fmt || '').slice(0, 40), ...(typeof o.path === 'string' && o.path ? { path: cleanPath(o.path) } : {}) }));
  x = { xid: m.xid, dir: 'in', fid: f.id, temp: !!f.temp, fromName: f.name, meta, total: meta.reduce((a, o) => a + o.size, 0), done: 0, sdp: m.sdp,
    got: meta.map(() => ({ ci: 0, state: CHAIN0, ok: null })), fi: 0, at: Date.now(), speed: 0 };
  xfers.set(x.xid, x);
  if (waitingFrom.delete(f.id)) renderWaiting(); // the files they had queued for us are here
  setState(x, 'asked', f.near ? 'Someone nearby. Check the safety code matches their screen, then accept.' : '');
  buzz();
  if (f.near) safetyCode(f).then(c => { x.safety = c; refreshCard(x); });
  // Favourites, and a one-time link we opened ourselves: no Accept tap (someone nearby always asks)
  const answer = typeof m.ans === 'string' && asksOut[m.ans] && asksOut[m.ans].fid === f.id ? asksOut[m.ans] : null;
  if (answer) { x.answer = answer.text; delete asksOut[m.ans]; saveAsks(); renderAsks(); leavePushAddress(); }
  const auto = !f.near && (f.fav || f.mine || answer || f.temp || (f.getting && Date.now() - f.getting < 120000));
  // Will it fit? The browser only lets a site use part of the phone's free space.
  const fits = !(navigator.storage && navigator.storage.estimate) ? Promise.resolve(true) : navigator.storage.estimate().then(e => {
    const free = (e.quota || 0) - (e.usage || 0);
    if (e.quota && free < x.total * 1.05 && x.state === 'asked') {
      setState(x, 'asked', `Needs ${fmtSize(x.total)}; this browser lets Drop use about ${fmtSize(Math.max(0, free))} here. Free up space first, or ask for fewer files.`);
      return false;
    }
    return true;
  }).catch(() => true);
  if (auto) fits.then(ok => {
    if (!ok || x.state !== 'asked') return;
    x.auto = true;
    toast(f.temp ? `Getting ${x.meta.length === 1 ? x.meta[0].name : x.meta.length + ' files'} from ${nameOf(f)}…`
      : answer ? `${nameOf(f)} is sending what you asked for: ${answer.text}` : f.mine ? `Receiving from your ${nameOf(f)}…` : `${nameOf(f)} is a favourite: receiving automatically.`);
    accept(x, x.sdp);
  });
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
    // Each piece starts decrypting the moment it arrives (in parallel); the in-order queue then
    // only checks, hashes and collects. Pieces are written to storage about 1 MB at a time, and the
    // progress (g.ci, g.state) moves only once they're on disk, so a resume never skips any.
    let seq = null, pend = null; // seq: what the next arriving piece is, decided on arrival
    const flush = async () => {
      if (!pend || !pend.parts.length) return;
      const { fi, ci0, ci, state, parts, bytes } = pend;
      const buf = new Uint8Array(bytes); let o = 0;
      for (const p of parts) { buf.set(new Uint8Array(p), o); o += p.byteLength; }
      pend = { fi, ci0: ci, ci, state, parts: [], bytes: 0 };
      await store.write(x.xid + '-' + fi, ci0 * CHUNK, buf.buffer);
      if (x.ch !== ch) return; // the link was replaced meanwhile: the new one starts from what we had
      const g = x.got[fi]; g.ci = ci; g.state = state;
      x.done += bytes;
      checkpoint(x);
    };
    const fail = why => { try { ch.send(JSON.stringify({ t: 'bad', why })); } catch (err) {} setState(x, 'failed', why); closePc(x); };
    ch.onopen = () => setState(x, 'receiving');
    ch.onclose = () => { if (x.ch === ch && x.state !== 'done') lost(x, 'Connection lost. It continues when the sender reconnects.'); };
    let tick = { t: performance.now(), b: x.done };
    ch.onmessage = e => {
      let pre = null; // this piece, already decrypting
      if (typeof e.data === 'string') {
        try { const m = JSON.parse(e.data); if (m.t === 'file') seq = { fi: m.fi, ci: m.from, n: m.n }; } catch (err) {}
      } else if (seq) {
        const ci = seq.ci++;
        pre = { fi: seq.fi, ci, out: quiet(crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce(seq.fi, ci), additionalData: aad(x.xid, seq.fi, ci, seq.n) }, key, e.data)) };
      }
      q = q.then(async () => {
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
          pend = { fi: m.fi, ci0: g.ci, ci: g.ci, state: g.state, parts: [], bytes: 0 };
        } else if (m.t === 'end') {
          const g = x.got[m.fi];
          if (!g || g.ok) return;
          await flush();
          await store.close(x.xid + '-' + m.fi);
          g.ok = g.ci === cur.n && b64u(g.state) === m.root;
          if (!g.ok) return fail(`${x.meta[m.fi].name} failed its SHA-256 check. If the other phone hasn't reopened Drop since an update, both should reopen it.`);
        } else if (m.t === 'line') { // many: the sender is sending to a few people at a time
          setState(x, 'receiving', m.wait ? 'Accepted. The sender is sending to others first; yours starts in a moment…' : '');
        } else if (m.t === 'fin') {
          if (x.got.some(g => !g.ok)) return fail('Some files are missing.');
          ch.send(JSON.stringify({ t: 'ok' }));
          // What actually arrived (read from our own copy, not what the sender said)
          try { const got = await filesOf(x); for (let i = 0; i < got.length; i++) x.meta[i].fmt = await sniff(got[i]); } catch (err) {}
          x.saving = pref('autoSave', false) && !isIOS; // (the Android app stays awake until they're saved)
          setState(x, 'done', 'Received and checked.');
          if (!x.temp) rememberReceived(x).catch(() => {}); // a one-time link leaves nothing behind
          if (x.saving) { // straight into Downloads / Gallery, no tap needed
            await sleep(500);
            await saveAll(x, false, true);
            x.saving = false; appBusy();
          }
          buzz();
          setTimeout(() => closePc(x), 1500);
        }
        return;
      }
      if (!cur || !pend || pend.fi !== cur.fi) return fail('A piece arrived without its file.');
      if (!pre || pre.fi !== cur.fi || pre.ci !== pend.ci) return fail('Pieces arrived out of order.');
      let plain;
      try { plain = await pre.out; }
      catch (err) { return fail('A piece failed its security check, so the transfer stopped.'); }
      pend.state = await chainStep(pend.state, plain);
      pend.parts.push(plain); pend.bytes += plain.byteLength; pend.ci++;
      if (pend.bytes >= WRITE_BATCH) await flush();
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
    flush: name => call('flush', { name }),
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
        savedAt: r.savedAt, logged: true, reacted: r.reacted });
    }
  }
  await idb.set('received', kept);
  const parts = await restorePartial(have);
  await idb.set('partial', parts);
  const keep = new Set([...kept, ...parts].flatMap(r => r.meta.map((m, i) => r.xid + '-' + i)));
  for (const q of (await idb.get('queue')) || []) q.meta.forEach((m, i) => keep.add(qname(q.xid, i)));
  for (const p of (await idb.get('inboxIn')) || []) p.meta.forEach((m, i) => keep.add(p.xid + '-' + i)); // half-collected (send and forget)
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
// Photos and videos need their real type and a matching extension, or the phone's Gallery may not
// list them (they'd sit in Downloads as a plain file)
const MEDIA_TYPES = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', heic: 'image/heic', heif: 'image/heif',
  avif: 'image/avif', bmp: 'image/bmp', mp4: 'video/mp4', m4v: 'video/x-m4v', mov: 'video/quicktime', webm: 'video/webm', '3gp': 'video/3gpp', mkv: 'video/x-matroska' };
const EXT_OF = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/gif': 'gif', 'image/webp': 'webp', 'image/heic': 'heic', 'image/heif': 'heif', 'image/avif': 'avif',
  'video/mp4': 'mp4', 'video/quicktime': 'mov', 'video/webm': 'webm', 'video/3gpp': '3gp' };
function mediaName(name, type) {
  const m = /\.([a-z0-9]{2,5})$/i.exec(name || ''), ext = m ? m[1].toLowerCase() : '';
  const byExt = MEDIA_TYPES[ext];
  if (byExt) return { name, type: byExt };                       // the extension decides
  if (EXT_OF[type]) return { name: (name || 'file') + '.' + EXT_OF[type], type }; // no extension: add one
  return { name, type: type || 'application/octet-stream' };
}
async function download(file) {
  let blob = file;
  const fixed = mediaName(file.name, file.type), type = fixed.type;
  if (fixed.type !== file.type && file.size > 700 * 1048576) blob = file.slice(0, file.size, type);
  if (file.size <= 700 * 1048576 && !window.__app) { // (the Android app streams it straight from storage)
    try { blob = new Blob([await file.arrayBuffer()], { type }); } catch (e) { blob = file; }
  }
  const a = el('a'); a.href = URL.createObjectURL(blob); a.download = fixed.name; a.rel = 'noopener';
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
    if (window.__app) return "this phone couldn't reach Android's push service. It needs Google Play services and internet; phones without Google services (e.g. newer Huawei) can't receive these.";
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
  $('settingsBtn').classList.toggle('attn', pushSupported() && Notification.permission === 'default');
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
// A message bubble: a tick for good news, an alert for problems
const BAD_TOAST = /^(couldn|can['’]t|that (code|link)|not |use \d|this browser can)|failed|isn['’]t valid|expired|blocked|didn['’]t answer|stopped accepting/i;
function toast(text) {
  const t = $('toast');
  const bad = BAD_TOAST.test(text);
  t.className = 'toast ' + (bad ? 'bad' : 'ok');
  t.textContent = '';
  const ic = el('span', 'toast-ic');
  try { ic.innerHTML = svgOf(bad ? 'alert' : 'check'); } catch (e) {}
  t.append(ic, el('span', 'toast-text', text));
  t.hidden = false;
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
  const fs = Object.values(friends).filter(f => !f.temp).sort((a, b) => (!!b.fav - !!a.fav) || nameOf(a).localeCompare(nameOf(b)));
  $('noFriends').hidden = fs.length > 0 || requests.size > 0;
  const fsig = JSON.stringify([fs.map(f => [f.id, f.name, f.nick, f.emoji, f.color, f.confirmed, online(f.id), !!f.push, !!f.fav, !!f.mine]), [...requests.keys()], Object.values(groups).map(g => [g.gid, g.name, g.members.join()])]);
  const rebuilt = fsig !== friendsSig;
  if (rebuilt) {
    friendsSig = fsig; list.textContent = '';
    // People who opened one of our shared links: add them only if we say so
    for (const r of requests.values()) {
      const li = el('li', 'friend request');
      const info = el('div', 'who');
      info.append(el('b', '', r.name), el('small', '', r.near || r.byId ? `${r.near ? 'Nearby, wants' : 'Found you by your Drop ID, and wants'} to be your friend. Safety code ${r.code || ''}: check it matches their screen.` : 'Wants to be your friend (used your shared link)'));
      const yes = el('button', 'btn', 'Add'), no = el('button', 'btn quiet', 'Ignore');
      yes.addEventListener('click', () => answerRequest(r, true));
      no.addEventListener('click', () => answerRequest(r, false));
      li.append(el('span', 'dot on'), info, yes, no);
      list.append(li);
    }
  } else fs.length = 0;
  for (const f of fs) {
    const li = el('li', 'friend');
    const inner = el('div', 'f-inner');
    const dot = avatarOf(f);
    dot.title = 'Nickname, colour and safety code';
    const info = el('div', 'who');
    info.title = 'Nickname, colour and safety code';
    info.addEventListener('click', () => openFriend(f));
    dot.addEventListener('click', () => openFriend(f));
    const until = f.hello && new Date(f.hello.until).toLocaleString([], { weekday: 'short', hour: 'numeric', minute: '2-digit' });
    const pending = !f.hello ? 'Waiting for them to confirm…'
      : f.hello.near ? (f.hello.until < Date.now() ? 'No answer. Remove and ask again when you\u2019re both nearby.' : 'Asked nearby. Waiting for them to accept…')
      : f.hello.until < Date.now() ? 'The link expired. Ask them for a new one.'
      : f.hello.link ? `Waiting for them to accept (until ${until})` : 'Waiting for them to confirm…';
    const on = f.confirmed && online(f.id);
    info.append(el('b', '', nameOf(f) + (f.fav ? ' \u2605' : '') + (f.mine ? ' \u00b7 your device' : '')), el('small', on ? 'ok' : '', !f.confirmed ? pending : on ? 'Has Drop open' : (f.push ? 'Not open · gets a ping' : "Not open · can't be pinged yet")));
    const send = el('button', 'btn small', 'Send');
    send.disabled = !f.confirmed;
    send.addEventListener('click', () => openSend(f));
    dot.classList.remove('online'); // the status dot below says it instead
    const pres = el('span', 'pres' + (on ? ' on' : '')); pres.title = on ? 'Online' : 'Offline'; pres.setAttribute('aria-label', pres.title);
    inner.append(dot, info, pres, send);
    const acts = el('div', 'f-actions');
    const ed = el('button', 'edit'); ed.type = 'button'; ed.append(icon('pen'), el('span', '', 'Edit'));
    const del = el('button', 'del'); del.type = 'button'; del.append(icon('trash'), el('span', '', 'Remove'));
    ed.addEventListener('click', () => { closeRows(); openFriend(f); });
    del.addEventListener('click', () => { closeRows(); removeFriend(f); });
    const loc = el('button', 'loc'); loc.type = 'button'; loc.append(icon('pin'), el('span', '', 'Location')); // share my location
    loc.disabled = !f.confirmed;
    loc.addEventListener('click', () => { closeRows(); openLocSheet(f); });
    acts.append(loc, ed, del);
    li.append(acts, inner);
    swipeRow(li, inner);
    list.append(li);
  }
  if (rebuilt) renderGroupRows(); // groups first, above the friends
  // transfers: a card is rebuilt only when its state changes; progress is updated in place
  // Incoming waiting for an answer come first, then the newest
  const xs = [...xfers.values()].sort((a, b) => ((b.state === 'asked') - (a.state === 'asked')) || (b.at - a.at));
  for (const [xid, c] of cards) if (!xfers.has(xid) || manyHidden(xfers.get(xid))) { c.el.remove(); cards.delete(xid); } // many: a batch shows one card
  for (const dir of ['in', 'out']) {
    const xl = $(dir === 'in' ? 'xIn' : 'xOut');
    const mine = xs.filter(x => x.dir === dir && !manyHidden(x));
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
  renderGroupSends(); renderMany(); renderAsks();
  renderHome();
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
  const viewable = x.dir === 'in' && x.state === 'done';
  x.meta.slice(0, 4).forEach((m, i) => {
    const li = el('li');
    li.append(el('span', 'x-name', m.name), el('span', 'x-fmt', [m.fmt, fmtSize(m.size)].filter(Boolean).join(' · ')));
    if (viewable && previewable(m)) { li.classList.add('can-view'); li.title = 'View'; li.addEventListener('click', () => openViewer(x, i)); }
    list.append(li);
  });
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
    if (x.dir === 'in') manyDeclineAllBtn(x, btn); // many
  }
  if (x.dir === 'in' && x.state === 'done') {
    const canShare = !!(navigator.canShare && navigator.share);
    let hint = '';
    const nView = x.meta.filter(previewable).length;
    if (nView) btn(nView > 1 ? `View ${nView}` : 'View', 'quiet', () => openViewer(x));
    if (isIOS && canShare) { // a web page can't write to Photos itself: the share sheet's Save does
      btn('Save to Photos', '', () => saveAll(x, true));
      hint = 'In the sheet, tap Save Image / Save Video (or Save to Files for documents).';
    } else if (isAndroid) { // downloads land in the Download album of Gallery and Google Photos
      btn('Save to Gallery', '', () => saveAll(x, false));
      if (canShare) btn('Share…', 'quiet', () => saveAll(x, true));
      hint = 'Saved into the Download album (Gallery, or Google Photos → Library → On this device).'
        + (canShare && !window.__app ? ' If Chrome says it can’t download, tap Share… and pick Files or Gallery.' : '');
    } else {
      btn('Download', '', () => saveAll(x, false));
      if (window.showDirectoryPicker) btn('Save to folder…', 'quiet', () => saveToFolder(x));
      if (canShare) btn('Share…', 'quiet', () => saveAll(x, true));
    }
    btn('Clear', 'quiet', () => { dropFiles(x); xfers.delete(x.xid); render(); });
    if (hint) c.append(el('div', 'x-hint', hint));
    if (!x.temp && friends[x.fid]) c.append(reactRow(x)); // "Got it ❤️" back to the sender
  }
  if (x.dir === 'out' && (x.state === 'lost' || x.state === 'waiting')) btn('Try again', '', () => sendOffer(x));
  if (x.dir === 'out' && x.state === 'waiting' && (friends[x.fid] || {}).push) btn('Ping again', 'quiet', () => pingFor(x));
  inboxCard(x, c, btn); // send and forget
  if (['connecting', 'waiting', 'sending', 'receiving', 'lost'].includes(x.state)) {
    btn('Cancel', 'quiet', () => { const fr = friends[x.fid]; if (fr) signal(fr, { t: 'cancel', xid: x.xid }); closePc(x); setState(x, 'cancelled'); dropFiles(x); });
  }
  if (['declined', 'cancelled', 'failed'].includes(x.state) || (x.dir === 'out' && x.state === 'done')) {
    btn('Clear', 'quiet', () => { dropFiles(x); xfers.delete(x.xid); render(); });
  }
  if (row.childElementCount) { const h = c.querySelector('.x-hint, .x-react'); c.insertBefore(row, h); }
  if (x.safety && !['done', 'declined', 'cancelled', 'failed'].includes(x.state)) {
    const s = el('div', 'x-safety'); s.append(el('small', '', 'Safety code'), el('b', '', x.safety));
    c.insertBefore(s, c.querySelector('.x-status'));
  }
  if (x.dir === 'out' && x.reaction) c.append(el('div', 'x-reacted', `${nameOf(friends[x.fid] || { name: x.fromName })} sent ${x.reaction}`));
  if (x.dir === 'out' && x.queued && ['waiting', 'lost', 'connecting'].includes(x.state)) c.append(el('div', 'x-hint', `Queued: kept on this device and sent by itself when ${nameOf(friends[x.fid])} opens Drop. If your Drop is closed then, you get a notification.`));
  return c;
}

async function removeFriend(f) {
  if (!confirm(`Remove ${f.name}? You won't be able to send each other files until you add each other again.`)) return;
  locEnd(f.id, true); // share my location: stop first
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
  if (!e.target.files || !e.target.files.length) return;
  deliver([...e.target.files]);
});
// Files go to whoever the Send sheet was opened for: a friend, a group, or a one-time link
function deliver(files, target = pickFor) {
  if (!files.length) return;
  if (target === LINK) { createShare(files); return; }
  if (typeof target === 'string' && target.startsWith('g:')) { sendToGroup(groups[target.slice(2)], files); return; }
  if (typeof target === 'string' && target.startsWith('m:')) { manyDeliver(target, files); return; } // many: several people nearby
  const f = friends[target];
  if (!f) { toast('Pick a friend first, then tap Send.'); return; }
  startSend(f, files);
}

// Add-friend sheet: our code, or scan theirs
const addSheet = $('addSheet');
function openAdd() {
  invite = { token: rand(12), until: Date.now() + 10 * 60 * 1000 };
  try {
    $('myQr').innerHTML = qrSvg(inviteUrl());
  } catch (e) { $('myQr').textContent = 'QR code unavailable.'; }
  $('myCodeName').textContent = me.name;
  findReset(); $('myId').textContent = myDropId ? showId(myDropId) : '';
  if (!myDropId) dropIdOf(me.pub).then(id => { myDropId = id; $('myId').textContent = showId(id); });
  renderAddNear();
  if (addSheet.showModal) addSheet.showModal(); else addSheet.setAttribute('open', '');
}
function closeAdd() { invite = null; if (addSheet.open) addSheet.close(); }
$('addBtn').addEventListener('click', openAdd);
$('addClose').addEventListener('click', closeAdd);
addSheet.addEventListener('close', () => { invite = null; findReset(); }); // the scanner has its own Close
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
let scanCtl = null; // torch, zoom and tap to focus (camControls, in the camera section)
function stopScanner() { scanning = false; if (camStream) camStream.getTracks().forEach(t => t.stop()); camStream = null; if (scanCtl) scanCtl.use(null); $('scanner').hidden = true; }
// The phone's own QR reader, where there is one
async function qrDetector() {
  try {
    if ('BarcodeDetector' in window && (!BarcodeDetector.getSupportedFormats || (await BarcodeDetector.getSupportedFormats()).includes('qr_code')))
      return new BarcodeDetector({ formats: ['qr_code'] });
  } catch (e) {}
  return null;
}
// What to do with a code that was read: true if it was one of ours
function scanUse(text) {
  const o = parseInvite(text), g = !o && parseGet(text);
  if (o) { stopScanner(); closeAdd(); useInvite(o); return true; }
  if (g) { stopScanner(); closeAdd(); useGet(g); return true; } // a one-time link for files: get them
  return false;
}
const notOurs = text => (/^https?:\/\//.test(text) && text.startsWith(location.origin) ? "That's the link to Drop itself, not a friend's code." : "That isn't a Drop code.");
async function openScanner() {
  const msg = $('scanMsg');
  msg.textContent = "Point at your friend's Drop code";
  $('scanner').hidden = false;
  if (!scanCtl) scanCtl = camControls({ stage: $('scanStage'), torch: $('scanTorch'), zoom: $('scanZoom') });
  if (!camOk()) { msg.textContent = 'This browser has no camera access here. Scan from a photo, or ask your friend to send their link instead.'; return; }
  let stream;
  try { stream = await camOpen({ w: 1920, h: 1080 }); }
  catch (e) { msg.textContent = camWhy(e) + ' Or scan from a photo, or ask your friend to send their link.'; return; }
  if ($('scanner').hidden || document.hidden || camStream) { camStop(stream); return; } // closed while the camera was starting
  camStream = stream;
  const cam = $('cam'); cam.srcObject = camStream; try { await cam.play(); } catch (e) {}
  if (camStream !== stream) return;
  scanCtl.use(stream);
  // The phone's own QR reader where there is one (fast), and jsQR as well: some phones have a
  // BarcodeDetector that never finds anything, and jsQR also reads light-on-dark codes.
  const detector = await qrDetector();
  let jsqr = false;
  try { await loadScript('/vendor/jsQR-1.4.0.js'); jsqr = !!window.jsQR; } catch (e) {}
  if (camStream !== stream) return;
  if (!detector && !jsqr) { msg.textContent = "Couldn't load the scanner. Check your connection, or ask your friend to send their link."; return; }
  const canvas = document.createElement('canvas'), ctx = canvas.getContext('2d', { willReadFrequently: true });
  scanning = true;
  let n = 0, js = 0;
  const tick = async () => {
    if (!scanning || camStream !== stream) return;
    let text = null;
    if (cam.readyState >= 2 && cam.videoWidth) {
      n++;
      if (detector) { try { const c = await detector.detect(cam); text = c[0] && c[0].rawValue; } catch (e) {} }
      if (!text && jsqr && (!detector || n % 2 === 0)) {
        try {
          // The part in the frame (and a little round it), at full sharpness: small, so quick to read.
          // Every third time the whole picture, for a code that isn't in the frame.
          const vw = cam.videoWidth, vh = cam.videoHeight;
          let x = 0, y = 0, w = vw, h = vh, most = 800;
          if (js++ % 3 !== 2) {
            const r = $('scanFrame').getBoundingClientRect(), pad = r.width * 0.12;
            const a = camPoint(cam, r.left - pad, r.top - pad), b = camPoint(cam, r.right + pad, r.bottom + pad);
            x = Math.max(0, a.x) * vw; y = Math.max(0, a.y) * vh; w = Math.min(1, b.x) * vw - x; h = Math.min(1, b.y) * vh - y;
            most = 560;
          }
          const s = Math.min(1, most / Math.max(w, h));
          canvas.width = Math.round(w * s); canvas.height = Math.round(h * s);
          ctx.drawImage(cam, x, y, w, h, 0, 0, canvas.width, canvas.height);
          const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const px = js % 2 ? camSoften(img.data, img.width, img.height) : img.data; // softened every other time: sharp dots are hard to read
          const code = window.jsQR(px, img.width, img.height, { inversionAttempts: 'attemptBoth' });
          text = code && code.data;
        } catch (e) {}
      }
    }
    if (text && scanning && camStream === stream) {
      if (scanUse(text)) return;
      msg.textContent = notOurs(text);
    }
    setTimeout(tick, 30);
  };
  tick();
}
// Scan from a photo: a screenshot of a friend's code, or a picture someone sent
async function qrFromFile(file) {
  const bmp = await createImageBitmap(file);
  const detector = await qrDetector();
  if (detector) { try { const c = await detector.detect(bmp); const hit = c.find(x => parseInvite(x.rawValue) || parseGet(x.rawValue)) || c[0]; if (hit && hit.rawValue) return hit.rawValue; } catch (e) {} }
  await loadScript('/vendor/jsQR-1.4.0.js');
  const k = Math.min(1, 2000 / Math.max(bmp.width, bmp.height)), c = document.createElement('canvas');
  c.width = Math.max(1, Math.round(bmp.width * k)); c.height = Math.max(1, Math.round(bmp.height * k));
  const g = c.getContext('2d', { willReadFrequently: true });
  g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); // a see-through PNG has a white page behind it
  g.drawImage(bmp, 0, 0, c.width, c.height);
  return qrFromPixels(window.jsQR, g.getImageData(0, 0, c.width, c.height).data, c.width, c.height);
}
$('scanPhotoBtn').addEventListener('click', () => { $('scanPhoto').value = ''; $('scanPhoto').click(); });
$('scanPhoto').addEventListener('change', async e => {
  const f = e.target.files && e.target.files[0]; if (!f) return;
  let text = null, bad = '';
  try { text = await qrFromFile(f); } catch (err) { bad = "Couldn't open that picture."; }
  if (text && scanUse(text)) return;
  toast(bad || (text ? notOurs(text) : "Couldn't find a Drop code in that picture."));
  if ($('scanner').hidden) openScanner(); // the picker put Drop in the background, which closes the scanner
});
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
  if ($('storageSub')) $('storageSub').textContent = persisted ? 'Protected' : 'Not protected yet';
}

// Settings sheet
const settingsSheet = $('settingsSheet');
function openSettings() {
  render(); renderPush(); askPersist(); renderPrefs(); renderLockPref(); renderThemeSeg(); renderSetSubs();
  setPage('setMain');
  if (settingsSheet.showModal) settingsSheet.showModal(); else settingsSheet.setAttribute('open', '');
}
$('settingsBtn').addEventListener('click', openSettings);
$('settingsClose').addEventListener('click', () => settingsSheet.close());

// Name
$('nameBtn').addEventListener('click', async () => {
  const n = cleanName(prompt('Name this device (your friends see it):', me.name));
  if (!n || n === me.name) return;
  me.name = n; await idb.set('me', me); vaultSoon(); announce(); render();
});

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (scanning) stopScanner(); notifyPaused();
    for (const x of xfers.values()) { // going away: save how far we got, and keep our own copy of what we were sending
      if (x.dir === 'in') checkpoint(x, true);
      else if (x.dir === 'out' && !x.temp && ['lost', 'connecting', 'waiting'].includes(x.state)) enqueue(x).catch(() => {});
    }
    return;
  }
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
  $('friendFav').checked = !!f.fav;
  $('friendMine').checked = !!f.mine;
  $('friendAsk').hidden = !f.confirmed || !!f.temp;
  renderLocFriend(); // share my location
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
    if ($('friendFav').checked) f.fav = true; else delete f.fav;
    if ($('friendMine').checked) f.mine = true; else delete f.mine;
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
  document.querySelectorAll('meta[name=theme-color]').forEach(m => { m.setAttribute('content', dark ? '#0A0A0C' : '#F4F4F6'); m.removeAttribute('media'); });
}
const themeNow = () => { try { return localStorage.getItem('drop-theme') || 'auto'; } catch (e) { return 'auto'; } };
const THEME_NAME = { auto: 'System default', light: 'Light', dark: 'Dark' };
function renderThemeSeg() {
  const t = themeNow();
  document.querySelectorAll('#themeSeg button').forEach(b => b.classList.toggle('on', b.dataset.themeVal === t));
  $('themeSub').textContent = THEME_NAME[t] || THEME_NAME.auto;
}
document.querySelectorAll('#themeSeg button').forEach(b => b.addEventListener('click', () => {
  try { localStorage.setItem('drop-theme', b.dataset.themeVal); } catch (err) {}
  applyTheme(b.dataset.themeVal); renderThemeSeg(); tap();
}));
renderThemeSeg();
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
      el('span', 'h-meta', `${fmtSize(h.total)} · ${word[h.state] || h.state} · ${d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}${h.r ? ' \u00b7 ' + h.r : ''}`));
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
var tab = 'home'; // var: render() can run before this line
const TABS = ['home', 'xfers', 'history'];
const TITLES = { home: 'Drop', xfers: 'Transfers', history: 'History' };
function showTab(name) {
  if (!TABS.includes(name)) name = 'home';
  const from = TABS.indexOf(tab), to = TABS.indexOf(name);
  tab = name;
  for (const t of TABS) {
    const p = $('tab-' + t);
    p.hidden = t !== name;
    const b = $('tabbtn-' + t);
    b.classList.toggle('on', t === name); b.setAttribute('aria-selected', String(t === name));
  }
  const p = $('tab-' + name);
  p.classList.remove('from-right', 'from-left'); void p.offsetWidth;
  if (from !== to) p.classList.add(to > from ? 'from-right' : 'from-left');
  $('pageTitle').textContent = TITLES[name];
  try { sessionStorage.setItem('drop-tab', name); } catch (e) {}
  if (name === 'history') renderHistory();
  window.scrollTo(0, 0);
}
document.querySelectorAll('.tab[data-tab]').forEach(b => b.addEventListener('click', () => showTab(b.dataset.tab)));
try { const t = sessionStorage.getItem('drop-tab'); if (t && $('tab-' + t)) showTab(t); } catch (e) {}
$('historyClear').addEventListener('click', async () => {
  if (!confirm('Clear the transfer history? (Files you received aren\u2019t touched.)')) return;
  await idb.set('history', []); histCache = []; renderHome(); renderHistory();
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
  const fs = confirmedFriends();
  if (fs.length === 1 && note === 'drop' && !nearList().length) { startSend(fs[0], files); return; }
  friendPicker(`Send ${files.length === 1 ? files[0].name : files.length + ' files'} to…`,
    `${fmtSize(files.reduce((a, f) => a + f.size, 0))} in all.`, f => startSend(f, files), files);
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
$('pickScanBtn').addEventListener('click', () => { // scan, then it goes to whoever this sheet is for
  const to = pickFor === LINK ? LINK : String(pickFor).startsWith('g:') ? pickFor : friends[pickFor];
  if (sendSheet.open) sendSheet.close();
  openDocScanner(to || null);
});
$('pickFolderBtn').addEventListener('click', () => { if (sendSheet.open) sendSheet.close(); $('pickFolder').value = ''; $('pickFolder').click(); });
$('pickFolder').addEventListener('change', e => {
  if (e.target.files && e.target.files.length) deliver([...e.target.files]);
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


// ---------------------------------------------------------------- look and feel: icons, home, gestures, sheets
// Line icons (24px grid), drawn into <i class="ic" data-ic="...">
const ICONS = {
  home: '<path d="M3.5 10.5 12 3.5l8.5 7"/><path d="M5.5 9v11h13V9"/><path d="M10 20v-5.5h4V20"/>',
  xfer: '<path d="M7 4v14M3.5 14.5 7 18l3.5-3.5M17 20V6M13.5 9.5 17 6l3.5 3.5"/>',
  clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
  send: '<path d="M20.5 3.5 10 14"/><path d="M20.5 3.5 14 20.5l-4-6.5-6.5-4z"/>',
  menu: '<path d="M4.5 7h15M4.5 12h9M4.5 17h12"/>',
  down: '<path d="M12 4v11M7.5 10.5 12 15l4.5-4.5"/><path d="M5 19.5h14"/>',
  up: '<path d="M12 20V9M7.5 13.5 12 9l4.5 4.5"/><path d="M5 4.5h14"/>',
  chev: '<path d="m9.5 6 6 6-6 6"/>',
  back: '<path d="m14.5 6-6 6 6 6"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.6-5.9"/><path d="M20 4v5h-5"/>',
  userplus: '<circle cx="10" cy="8" r="3.5"/><path d="M3.5 20c.6-3.7 3.2-5.5 6.5-5.5 1.6 0 3 .4 4.1 1.2"/><path d="M18 14v6M15 17h6"/>',
  mouse: '<rect x="6.5" y="3" width="11" height="18" rx="5.5"/><path d="M12 7v3"/>',
  sliders: '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
  bell: '<path d="M6 16v-5a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
  box: '<path d="M3.5 7.5 12 3l8.5 4.5v9L12 21l-8.5-4.5z"/><path d="M3.5 7.5 12 12l8.5-4.5M12 12v9"/>',
  book: '<path d="M5 4.5h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3z"/><path d="M5 17.5a3 3 0 0 1 3-3h11"/>',
  palette: '<path d="M12 3a9 9 0 1 0 0 18c1.2 0 1.8-.8 1.8-1.7 0-1.3-1-1.6-1-2.6 0-.8.6-1.4 1.5-1.4H17a4 4 0 0 0 4-4C21 6.6 17 3 12 3z"/><circle cx="7.5" cy="11.5" r="1"/><circle cx="10" cy="7.5" r="1"/><circle cx="14.5" cy="7.5" r="1"/>',
  lock: '<rect x="5" y="10.5" width="14" height="10" rx="3"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>',
  timer: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 2M9.5 2.5h5"/>',
  wifi: '<path d="M2.5 9a14 14 0 0 1 19 0M5.5 12.5a9.5 9.5 0 0 1 13 0M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2.5h8a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  shield: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/><path d="m9 12 2 2 4-4"/>',
  qr: '<rect x="4" y="4" width="6" height="6" rx="1.5"/><rect x="14" y="4" width="6" height="6" rx="1.5"/><rect x="4" y="14" width="6" height="6" rx="1.5"/><path d="M14 14h2.5v2.5H14zM17.5 17.5H20V20h-2.5z"/>',
  pen: '<path d="M4 20h4L19 9a2.8 2.8 0 0 0-4-4L4 16z"/><path d="m13.5 6.5 4 4"/>',
  image: '<rect x="3.5" y="4.5" width="17" height="15" rx="3"/><circle cx="9" cy="10" r="1.8"/><path d="m4 17 5-4.5 4 3.5 2.5-2 4.5 3.5"/>',
  file: '<path d="M6 3h8l4.5 4.5V21H6z"/><path d="M14 3v4.5h4.5"/>',
  phone: '<rect x="6.5" y="2.5" width="11" height="19" rx="2.5"/><path d="M10.5 18.5h3"/>',
  trash: '<path d="M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13"/>',
  check: '<path d="m5.5 12.5 4 4 9-9"/>',
  group: '<circle cx="9" cy="8" r="3.2"/><path d="M3 19c.6-3.3 3-5 6-5s5.4 1.7 6 5"/><circle cx="17" cy="9" r="2.4"/><path d="M16.5 13.6c2.4.1 4 1.5 4.5 4.2"/>',
  crop: '<path d="M6 2.5V18h15.5"/><path d="M2.5 6H18v15.5"/>',
  blur: '<circle cx="7" cy="7" r="1.4"/><circle cx="12" cy="7" r="1.4"/><circle cx="17" cy="7" r="1.4"/><circle cx="7" cy="12" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="17" cy="12" r="1.4"/><circle cx="7" cy="17" r="1.4"/><circle cx="12" cy="17" r="1.4"/><circle cx="17" cy="17" r="1.4"/>',
  undo: '<path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>',
  scan: '<path d="M4 8V5.5A1.5 1.5 0 0 1 5.5 4H8M16 4h2.5A1.5 1.5 0 0 1 20 5.5V8M20 16v2.5a1.5 1.5 0 0 1-1.5 1.5H16M8 20H5.5A1.5 1.5 0 0 1 4 18.5V16"/><path d="M4 12h16"/>',
  rotate: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
  flip: '<path d="M12 3v18" stroke-dasharray="2 2.5"/><path d="M9 7 3.5 17H9zM15 7l5.5 10H15z"/>',
  link: '<path d="M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1 1"/><path d="M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1-1"/>',
  star: '<path d="m12 3.5 2.6 5.3 5.9.9-4.3 4.1 1 5.8-5.2-2.7-5.2 2.7 1-5.8-4.3-4.1 5.9-.9z"/>',
  alert: '<path d="M12 7.5v6"/><circle cx="12" cy="17" r=".6"/><circle cx="12" cy="12" r="9"/>',
  camera: '<path d="M4 8a2 2 0 0 1 2-2h2l1.5-2.5h5L16 6h2a2 2 0 0 1 2 2v9.5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z"/><circle cx="12" cy="12.5" r="3.6"/>',
  torch: '<path d="M13 2.5 5 13.5h6l-1 8 8.5-11.5h-6.5z"/>',
  spark: '<path d="M12 3.5c.6 4.2 2.3 6 6.5 6.5-4.2.6-5.9 2.3-6.5 6.5-.6-4.2-2.3-5.9-6.5-6.5 4.2-.5 5.9-2.3 6.5-6.5z"/>',
};
const svgOf = n => `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[n] || ''}</svg>`;
function icon(name, cls = '') { const i = el('i', 'ic ' + cls); i.innerHTML = svgOf(name); return i; }
document.querySelectorAll('[data-ic]').forEach(i => { i.innerHTML = svgOf(i.dataset.ic); });
// QR code drawn our way: round dots, rounded corner markers, Drop's mark in the middle
// (error correction Q, so it stays readable with the middle covered; always dark dots on white,
// because many phone cameras can't read a light-on-dark code)
// Drop's mark: a white drop with a down arrow (drawn on the purple square in the middle of every QR code)
const DROP_MARK = '<path fill="#fff" d="M12 2.6c-.35 0-.68.18-.88.47C8.2 7.2 5.6 10.8 5.6 14.4a6.4 6.4 0 0 0 12.8 0c0-3.6-2.6-7.2-5.52-11.33A1.07 1.07 0 0 0 12 2.6z"/>'
  + '<path class="qr-logo-arrow" fill="none" stroke="#7A3CFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M12 10.6v6.2M9.4 14.3 12 16.9l2.6-2.6"/>';
function qrSvg(text) {
  const qr = qrcode(0, 'Q'); qr.addData(text); qr.make();
  const n = qr.getModuleCount(), q = 1, size = n + 2 * q;
  const finder = (r, c) => (r < 7 && c < 7) || (r < 7 && c >= n - 7) || (r >= n - 7 && c < 7);
  const L = Math.round(n * 0.18) | 1, lo = (n - L) / 2;               // the cleared middle
  const mid = (r, c) => r >= lo - 0.5 && r < lo + L - 0.5 && c >= lo - 0.5 && c < lo + L - 0.5;
  let dots = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) {
    if (qr.isDark(r, c) && !finder(r, c) && !mid(r, c)) dots += `<circle cx="${c + q + 0.5}" cy="${r + q + 0.5}" r="0.43"/>`;
  }
  const eye = (r, c) => `<rect x="${c + q + 0.5}" y="${r + q + 0.5}" width="6" height="6" rx="1.9" fill="none" stroke="currentColor" stroke-width="1"/>`
    + `<rect x="${c + q + 2}" y="${r + q + 2}" width="3" height="3" rx="0.9"/>`;
  const m = lo + q - 0.2, ms = L + 0.4;
  const logo = `<rect class="qr-logo" x="${m}" y="${m}" width="${ms}" height="${ms}" rx="${ms * 0.3}"/>`
    + `<g transform="translate(${m + ms * 0.14} ${m + ms * 0.14}) scale(${(ms * 0.72) / 24})">${DROP_MARK}</g>`;
  return `<svg viewBox="0 0 ${size} ${size}" role="img" aria-label="Your Drop code" fill="currentColor">${dots}${eye(0, 0)}${eye(0, n - 7)}${eye(n - 7, 0)}${logo}</svg>`;
}
function tap() { try { navigator.vibrate && navigator.vibrate(8); } catch (e) {} }

function avatarOf(f, cls = 'avatar') {
  const a = el('span', cls);
  a.textContent = (f && f.emoji) || (nameOf(f) || '?').trim().charAt(0).toUpperCase() || '?';
  if (f && f.color) { a.style.background = f.color; a.style.color = '#fff'; }
  if (f && f.confirmed && online(f.id)) a.classList.add('online');
  return a;
}
const confirmedFriends = () => Object.values(friends).filter(f => f.confirmed && !f.temp)
  .sort((a, b) => (!!b.fav - !!a.fav) || (online(b.id) - online(a.id)) || nameOf(a).localeCompare(nameOf(b)));
function setAmount(node, bytes) {
  const [n, u] = fmtSize(Math.round(bytes || 0)).split(' ');
  node.textContent = n; node.append(el('small', '', u));
}

// ---- Home: summary, waiting offer, quick send, things for you, tiles
let histCache = null;
async function loadHist() { histCache = (await idb.get('history')) || []; renderHome(); }
let quickSig = '', fySig = '', installEvt = null;
window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); installEvt = e; fySig = ''; renderHome(); });
window.addEventListener('appinstalled', () => { installEvt = null; fySig = ''; renderHome(); });

function renderHome() {
  if (!me || !$('sumAmount')) return;
  const ini = (me.name || '?').trim().charAt(0).toUpperCase();
  $('meInitial').textContent = ini; $('meAvatar').textContent = ini;
  const now = new Date(), monthStart = new Date(now.getFullYear(), now.getMonth(), 1).getTime();
  const all = histCache || [], done = all.filter(h => h.state === 'done');
  $('sumLabel').textContent = `Shared in ${now.toLocaleString([], { month: 'long' })}`;
  setAmount($('sumAmount'), done.filter(h => h.at >= monthStart).reduce((a, h) => a + h.total, 0));
  const fs = confirmedFriends();
  // the last two things that happened
  const rec = $('recent'); rec.textContent = '';
  const last = done.slice(-2).reverse();
  if (!last.length) rec.append(el('li', '', 'Nothing shared yet. Your first send is one tap away.'));
  for (const h of last) {
    const li = el('li');
    const who = (friends[h.fid] && nameOf(friends[h.fid])) || h.who;
    const what = h.n === 1 ? h.first : `${h.n} files`;
    li.append(icon(h.dir === 'out' ? 'up' : 'down', 'r-ic ' + h.dir), el('span', '', h.dir === 'out' ? `Sent ${what} to ${who}` : `Got ${what} from ${who}`));
    rec.append(li);
  }
  // someone wants to send us something
  const asked = [...xfers.values()].filter(x => x.state === 'asked');
  $('needsCard').hidden = !asked.length;
  if (asked.length) {
    const x = asked[0], n = x.meta.length;
    $('needsTitle').textContent = `${nameOf(friends[x.fid] || { name: x.fromName })} wants to send you ${n} ${n === 1 ? 'file' : 'files'}`;
    $('needsSub').textContent = asked.length > 1 ? `And ${asked.length - 1} more. Tap to answer.` : `${fmtSize(x.total)} · tap to accept or decline`;
  }
  // quick send
  const qs = JSON.stringify([fs.map(f => [f.id, nameOf(f), f.emoji, f.color, online(f.id), !!f.fav, !!f.mine]), Object.values(groups).map(g => [g.gid, g.name, g.members.length])]);
  renderNearby();
  if (qs !== quickSig && $('quick')) { // (the Quick send row is gone from Home)
    quickSig = qs;
    const q = $('quick'); q.textContent = '';
    const add = el('button', 'q-item add'); add.type = 'button';
    const aa = el('span', 'avatar'); aa.append(icon('plus'));
    add.append(aa, el('span', '', 'Add'));
    add.addEventListener('click', () => { tap(); openAdd(); });
    const lk = el('button', 'q-item add'); lk.type = 'button';
    const la = el('span', 'avatar'); la.append(icon('link'));
    lk.append(la, el('span', '', 'Link'));
    lk.title = 'Send with a one-time link or QR code';
    lk.addEventListener('click', () => { tap(); sendWithLink(); });
    const sc = el('button', 'q-item add'); sc.type = 'button';
    const sa = el('span', 'avatar'); sa.append(icon('scan'));
    sc.append(sa, el('span', '', 'Scan'));
    sc.title = 'Scan a document into a PDF';
    sc.addEventListener('click', () => { tap(); openDocScanner(null); });
    q.append(add, lk, sc);
    const mine = fs.filter(f => f.mine);
    if (mine.length) { // your own devices, as one "Me"
      const b = el('button', 'q-item'); b.type = 'button';
      const a = el('span', 'avatar me'); a.textContent = 'Me';
      if (mine.some(f => online(f.id))) a.classList.add('online');
      b.append(a, el('span', '', mine.length === 1 ? nameOf(mine[0]) : 'My devices'));
      b.title = 'Send to your own devices';
      b.addEventListener('click', () => { tap(); if (mine.length === 1) openSend(mine[0]); else pickFrom('Send to which device?', mine, d => openSend(d)); });
      q.append(b);
    }
    for (const g of Object.values(groups)) {
      const b = el('button', 'q-item'); b.type = 'button';
      const a = el('span', 'avatar grp'); a.append(icon('group'));
      b.append(a, el('span', '', g.name));
      b.title = `Send to ${g.name} (${g.members.length})`;
      b.addEventListener('click', () => { tap(); openSendGroup(g); });
      q.append(b);
    }
    for (const f of fs.filter(f => !f.mine)) {
      const b = el('button', 'q-item'); b.type = 'button';
      b.append(avatarOf(f), el('span', '', nameOf(f)));
      b.addEventListener('click', () => { tap(); openSend(f); });
      q.append(b);
    }
  }
  renderForYou(fs);
  renderLocCards(); // share my location: friends sharing with us
  const touch = matchMedia('(pointer: coarse)').matches;
  $('swipeHint').hidden = !(touch && fs.length && !pref('swiped', false));
}

// Gentle suggestions, one or two at a time; each can be dismissed for good
function renderForYou(fs) {
  const off = pref('fyOff', []);
  const items = [];
  if (!backedUp()) items.push({ id: 'backup', icon: 'lock', round: 'accent', title: 'Turn on backup', sub: 'Save a passkey: Face ID or your fingerprint brings Drop and your friends back on any phone or browser.', cta: 'Turn on', fn: () => { openSettings(); setPage('setKey'); } });
  if (!fs.length) items.push({ id: 'add', icon: 'userplus', round: 'green', title: 'Add your first friend', sub: 'Show your code, or scan theirs. It takes ten seconds.', cta: 'Add', fn: openAdd });
  // Only while notifications are off: not yet allowed, or blocked. Once allowed, Home stays quiet
  // (a push address that failed to register is explained in Settings → Notifications instead).
  if (pushSupported() && Notification.permission === 'default')
    items.push({ id: 'notify', icon: 'bell', round: 'accent', title: 'Turn on notifications', sub: 'Get pinged when a friend sends you files, even with Drop closed.', cta: 'Turn on', fn: () => $('notifyBtn').click() });
  else if (pushSupported() && Notification.permission === 'denied')
    items.push({ id: 'notifyOff', icon: 'bell', round: 'accent', title: 'Notifications are off', sub: 'You won\u2019t be pinged when friends send files. Allow notifications for Drop in your phone or browser settings.', cta: 'How', fn: () => { openSettings(); setPage('setNotify'); } });
  if (!standalone()) items.push({ id: 'install', icon: 'phone', round: 'blue', title: 'Put Drop on your home screen',
    sub: isIOS ? 'Tap Share, then Add to Home Screen. It opens like an app and keeps your files safe.' : 'It opens like an app and keeps your friends and files safe.',
    cta: installEvt ? 'Install' : '', fn: installEvt ? async () => { installEvt.prompt(); try { await installEvt.userChoice; } catch (e) {} installEvt = null; fySig = ''; renderHome(); } : null });
  items.push({ id: 'hotspot', icon: 'wifi', round: '', title: 'Sending big videos?', sub: 'Next to each other, turn on Personal Hotspot on one phone: fastest, and no mobile data.' });
  const show = items.filter(i => !off.includes(i.id)).slice(0, 2);
  const sig = JSON.stringify(show.map(i => [i.id, i.cta || '']));
  if (sig === fySig) return;
  fySig = sig;
  const box = $('forYou'); box.textContent = '';
  for (const i of show) {
    const c = el(i.href ? 'a' : (i.fn ? 'button' : 'div'), 'card ' + (i.big ? 'fy-big' : 'fy'));
    if (i.href) { c.href = i.href; c.target = '_blank'; c.rel = 'noopener'; }
    if (c.tagName === 'BUTTON') c.type = 'button';
    const x = el('button', 'fy-x', '×'); x.type = 'button'; x.setAttribute('aria-label', 'Dismiss');
    x.addEventListener('click', e => { e.preventDefault(); e.stopPropagation(); setPref('fyOff', [...pref('fyOff', []), i.id]); fySig = ''; renderHome(); });
    if (i.big) {
      c.append(el('p', 'label', 'Try'), el('b', '', i.title), el('small', '', i.sub), el('span', 'art art-spark'), x);
    } else {
      const r = el('span', 'round ' + (i.round || '')); r.append(icon(i.icon));
      const t = el('span', 'row-text'); t.append(el('b', '', i.title), el('small', '', i.sub));
      c.append(r, t);
      if (i.cta) { const b = el('span', 'btn small', i.cta); c.append(b); }
      c.append(x);
    }
    if (i.fn) c.addEventListener('click', () => { tap(); i.fn(); });
    box.append(c);
  }
}

// Sending from the big button: three choices first (a one-time link, people nearby, friends),
// then the people in the one picked
function friendPicker(title, note, onPick, files = null) {
  const sh = $('pickFriendSheet'), list = $('pickFriendList');
  const row = (avatar, b1, s1, fn, cls = '') => {
    const b = el('button', 'lrow' + (cls ? ' ' + cls : '')); b.type = 'button';
    const t = el('span', 'row-text'); t.append(el('b', '', b1), el('small', '', s1));
    b.append(avatar, t, icon('chev', 'chev'));
    b.addEventListener('click', () => { tap(); fn(); });
    return b;
  };
  const round = (name, cls = '') => { const r = el('span', 'avatar' + (cls ? ' ' + cls : '')); r.append(icon(name)); return r; };
  const pick = f => { sh.close(); onPick(f); };
  const page = (t, n, items, back) => {
    $('pickFriendTitle').textContent = t; $('pickFriendNote').textContent = n || ''; $('pickFriendNote').hidden = !n;
    list.textContent = ''; sh.querySelectorAll('.pick-back').forEach(n => n.remove());
    if (back) {
      const b = el('button', 'pick-back'); b.type = 'button'; b.append(icon('back'), el('span', '', 'Back'));
      b.addEventListener('click', () => { tap(); top(); });
      $('pickFriendNote').before(b);
    }
    list.append(...items);
  };
  const near = () => {
    const ns = nearList();
    page('People near me', ns.length ? 'On your Wi-Fi right now. They accept after checking the safety code.' : '',
      ns.length ? [...manyNearRows(ns, { files, row, round, page, close: () => sh.close() }), // many: everyone, or tick several
        ...ns.map(n => row(round('wifi'), n.name, 'Nearby, on your network', () => pick(nearFriend(n))))]
        : [el('p', 'hint pick-empty', 'Nobody with Drop open on your Wi-Fi right now. Ask them to open Drop on the same network.')], true);
  };
  const people = () => {
    const fs = confirmedFriends().sort((a, b) => (b.fav ? 1 : 0) - (a.fav ? 1 : 0) || (online(b.id) ? 1 : 0) - (online(a.id) ? 1 : 0));
    page('Friends', fs.length ? 'Friends with Drop open get it fastest.' : '',
      fs.length ? fs.map(f => row(avatarOf(f), nameOf(f) + (f.fav ? ' \u2605' : '') + (f.mine ? ' \u00b7 your device' : ''),
        online(f.id) ? 'Has Drop open' : (f.push ? 'Gets a ping to open Drop' : 'Not open right now'), () => pick(f)))
        : [row(round('userplus'), 'Add a friend', 'Show your code, or scan theirs.', () => { sh.close(); openAdd(); })], true);
  };
  const top = () => {
    const nn = nearList().length, fs = confirmedFriends(), on = fs.filter(f => online(f.id)).length;
    page(title, note, [
      row(round('link', 'accent'), 'Share with a one-time link', 'A link or QR code for anyone. Works once, for 30 minutes.',
        () => { sh.close(); files ? createShare(files) : sendWithLink(); }),
      row(round('wifi', 'blue'), 'Share to people near me', nn ? `${nn} on your Wi-Fi right now` : 'Nobody nearby right now', near),
      row(round('group', 'green'), 'Share to friends', fs.length ? `${fs.length} ${fs.length === 1 ? 'friend' : 'friends'}` + (on ? ` · ${on} with Drop open` : '') : 'Add your first friend', people),
    ]);
  };
  top();
  if (sh.showModal) { if (!sh.open) sh.showModal(); } else sh.setAttribute('open', '');
}
function sendSomething() {
  tap();
  friendPicker('Send to…', '', f => openSend(f));
}
$('heroSend').addEventListener('click', sendSomething);
$('heroScan').addEventListener('click', () => { tap(); openDocScanner(null); });
$('dockSend').addEventListener('click', sendSomething);
$('dockMe').addEventListener('click', () => { tap(); openSettings(); });
$('needsCard').addEventListener('click', () => { tap(); showTab('xfers'); });
document.querySelectorAll('.dock .tab[data-tab]').forEach(b => b.addEventListener('click', tap));

// ---------------------------------------------------------------- reactions: "Got it ❤️"
const REACTIONS = ['\u2764\ufe0f', '\ud83d\udc4d', '\ud83d\ude02', '\ud83d\ude4f', '\ud83d\udd25'];
let sentReacts = {}; // fid -> [{ xid, r, at }]: reactions we sent, kept in the mailbox note until they've seen them
function reactRow(x) {
  const row = el('div', 'x-react');
  if (x.reacted) { row.append(el('small', '', `You sent ${x.reacted}`)); return row; }
  row.append(el('small', '', 'Send a reaction'));
  for (const r of REACTIONS) {
    const b = el('button', 'react-b', r); b.type = 'button'; b.setAttribute('aria-label', 'React ' + r);
    b.addEventListener('click', () => sendReaction(x, r));
    row.append(b);
  }
  return row;
}
async function sendReaction(x, r) {
  const f = friends[x.fid];
  if (!f || x.reacted) return;
  tap();
  x.reacted = r; refreshCard(x);
  const list = (await idb.get('received')) || [];
  const rec = list.find(o => o.xid === x.xid); if (rec) { rec.reacted = r; idb.set('received', list); }
  await signal(f, { t: 'react', xid: x.xid, r });
  if (!online(f.id)) { // their Drop is closed: it waits in our note for them, and they get a ping
    (sentReacts[f.id] = (sentReacts[f.id] || []).filter(o => Date.now() - o.at < 7 * 864e5)).push({ xid: x.xid, r, at: Date.now() });
    sentReacts[f.id] = sentReacts[f.id].slice(-10);
    await idb.set('sentReacts', sentReacts);
    leavePushAddress();
    if (f.push) ping(f.push, me.id, 1, 'react');
  }
}
async function gotReaction(f, m, quiet) {
  if (!m || typeof m.xid !== 'string' || !REACTIONS.includes(m.r)) return;
  const list = (await idb.get('history')) || [];
  const h = list.find(o => o.xid === m.xid && o.dir === 'out' && o.fid === f.id);
  const x = xfers.get(m.xid);
  if ((h && h.r === m.r) || (x && x.reaction === m.r)) return; // already shown
  if (h) { h.r = m.r; await idb.set('history', list); histCache = list; if (tab === 'history') renderHistory(); }
  if (x && x.dir === 'out') { x.reaction = m.r; refreshCard(x); }
  if (!h && !x) return;
  toast(`${nameOf(f)} sent ${m.r} for your files`);
  notice(`react-${m.xid}-${m.r}`, f.id, 'star', `Sent ${m.r} for your files`, 'history');
  if (!quiet) buzz();
}

// ---------------------------------------------------------------- the queue: send when they come online
// Files for a friend whose Drop is closed are copied into Drop's private storage, so they survive
// this page closing. Our mailbox note tells them files are waiting; when they open Drop, their
// Drop pings ours ("ready"), and the transfer starts by itself as soon as both are open.
const qname = (xid, i) => `q${xid}-${i}`;
async function enqueue(x) {
  if (x.queued || !x.files) return;
  x.queued = true;
  try {
    for (let i = 0; i < x.files.length; i++) {
      const file = x.files[i], name = qname(x.xid, i);
      await store.open(name, false);
      for (let off = 0; off < file.size; off += 4 * 1048576) {
        const data = await file.slice(off, Math.min(file.size, off + 4 * 1048576)).arrayBuffer();
        await store.write(name, off, data);
      }
      await store.close(name);
    }
  } catch (e) { x.queued = false; return; } // no room: it still waits while this page is open
  const list = ((await idb.get('queue')) || []).filter(q => q.xid !== x.xid);
  list.push({ xid: x.xid, fid: x.fid, meta: x.meta, total: x.total, at: x.at });
  await idb.set('queue', list);
  refreshCard(x);
  leavePushAddress();
}
async function unqueue(x) {
  x.queued = false;
  const list = (await idb.get('queue')) || [];
  const q = list.find(o => o.xid === x.xid);
  await idb.set('queue', list.filter(o => o.xid !== x.xid));
  if (q) q.meta.forEach((m, i) => store.remove(qname(q.xid, i)).catch(() => {}));
  leavePushAddress();
}
async function restoreQueue() {
  const list = ((await idb.get('queue')) || []).filter(q => Date.now() - q.at < 7 * 864e5 && friends[q.fid]);
  sentReacts = (await idb.get('sentReacts')) || {};
  for (const q of list) {
    if (xfers.has(q.xid)) continue;
    let files;
    try { files = await Promise.all(q.meta.map((m, i) => store.file(qname(q.xid, i), m.name, m.type))); } catch (e) { continue; }
    const x = { xid: q.xid, dir: 'out', fid: q.fid, files, meta: q.meta, total: q.total, done: 0, chain: files.map(() => new Map()),
      at: q.at, speed: 0, queued: true, pinged: true, state: 'waiting', note: `Waiting for ${nameOf(friends[q.fid])} to open Drop…` };
    xfers.set(x.xid, x);
  }
  render();
  for (const f of Object.values(friends)) if (online(f.id)) retryWaiting(f.id);
}
// What our note to one friend says besides the push address
function noteFor(fid) {
  const out = {};
  const qs = [...xfers.values()].filter(x => x.dir === 'out' && x.queued && x.fid === fid && !['done', 'declined', 'cancelled', 'failed'].includes(x.state));
  out.queued = qs.length ? { n: qs.reduce((a, x) => a + x.meta.length, 0), size: qs.reduce((a, x) => a + x.total, 0), at: Math.max(...qs.map(x => x.at)) } : null;
  const rs = (sentReacts[fid] || []).filter(o => Date.now() - o.at < 7 * 864e5);
  if (rs.length) out.reacts = rs.map(({ xid, r }) => ({ xid, r }));
  const as = Object.values(asksOut).filter(a => a.fid === fid && Date.now() - a.at < 3 * 864e5);
  if (as.length) out.asks = as.map(({ rid, text, at }) => ({ rid, text, at }));
  out.loc = locNoteFor(fid); // share my location: the latest position while sharing, else null
  return out;
}
// A friend has files waiting for us: show it, and ping them once so their Drop sends them
const waitingFrom = new Map(); // fid -> { n, size, at }
function noteQueued(f, q) {
  if (!q || !q.n || Date.now() - (q.at || 0) > 7 * 864e5) { if (waitingFrom.delete(f.id)) renderWaiting(); return; }
  if ([...xfers.values()].some(x => x.dir === 'in' && x.fid === f.id && x.state !== 'done')) return; // already coming
  waitingFrom.set(f.id, { n: Math.max(1, q.n | 0), size: Math.max(0, +q.size || 0), at: q.at });
  renderWaiting();
  notice(`queued-${f.id}-${q.at}`, f.id, 'clock', `Has ${q.n === 1 ? 'a file' : (q.n | 0) + ' files'} waiting for you`, 'xfers');
  const key = 'readyPing-' + f.id;
  // give their Drop a moment to show up first: if it's open, the files simply start
  if (pref(key, 0) !== q.at && f.push) setTimeout(() => {
    if (online(f.id) || !waitingFrom.has(f.id) || pref(key, 0) === q.at) return;
    setPref(key, q.at); ping(f.push, me.id, q.n, 'ready');
  }, 8000);
}
function renderWaiting() {
  const box = $('xInWait'); if (!box) return;
  box.textContent = '';
  for (const [fid, q] of waitingFrom) {
    const f = friends[fid]; if (!f) continue;
    const c = el('div', 'card quietcard');
    const r = el('span', 'round accent'); r.append(icon('clock'));
    const t = el('span', 'row-text');
    t.append(el('b', '', `${nameOf(f)} has ${q.n} ${q.n === 1 ? 'file' : 'files'} waiting for you`),
      el('small', '', `${fmtSize(q.size)}. ` + (f.push ? `${nameOf(f)} got a notification: the files come in as soon as their Drop is open.`
        : `They come in by themselves the next time ${nameOf(f)} has Drop open. Keep yours open.`)));
    c.append(r, t); box.append(c);
  }
  $('noIn').hidden = $('noIn').hidden || waitingFrom.size > 0;
}

// ---------------------------------------------------------------- send and forget (the inbox)
// A friend's Drop is closed and you can't wait: "Send now" uploads the files to Drop's server
// (/api/inbox), encrypted on this phone, and you can close Drop. Their Drop collects them the next
// time it opens (or when the ping / our relay message arrives), checks every file exactly like a
// live transfer, and deletes the server copy. The server deletes anything left after 7 days.
//  - Keys: from the pair key (pairKeys, as fileKey does), one AES-256-GCM key per delivery, used
//    with the same per-piece nonces (file, piece) and the same SHA-256 chain per file. The file
//    names and sizes travel in a manifest under a second per-delivery key.
//  - The box: a secret both phones derive for "sender → recipient". It is the only way to find,
//    add to, read or delete deliveries on the server, which stores data under a hash of it.
//  - Upload and download go in parts of INBOX_PP pieces (~2.9 MB; functions take ~6 MB at most).
//    After each part a checkpoint (file, part, chain state) is written down, so closing Drop mid-way
//    resumes from that part: the sender from its queued copy (enqueue), the receiver from what's on disk.
// Hooks elsewhere: sendOffer (a delivery via the server never goes live), setState (cancel / fail),
// card (the buttons), onRelay ('inbox', 'collected'), collectMailbox (collect too), restoreReceived
// (keep half-collected files), start (resume uploads).
const INBOX_PP = 48;                     // pieces per part
const INBOX_MAX = 1024 * 1024 * 1024;    // per delivery (the server's limit, inbox.mjs)
const INBOX_LIFE = 7 * 864e5;
const inboxUpIds = new Set();            // deliveries being uploaded, from this visit or an earlier one
let inboxCollecting = false;
class InboxError extends Error { constructor(msg, kind = 'net') { super(msg); this.kind = kind; } } // net | fatal | gone
const inboxAad = (xid, fi, ci, n) => enc.encode(`inbox|${xid}|${fi}|${ci}|${n}`);
const inboxCt = (size, ci) => Math.min(size, (ci + 1) * CHUNK) - ci * CHUNK + 16; // bytes of one sealed piece
const inboxWire = m => { const n = chunksOf(m.size); return m.size + 16 * n; };       // bytes of one file on the server

// The box secret for from → to (both phones work out the same one) and the keys of one delivery
const inboxBoxes = new Map();
async function inboxBox(f, from, to) {
  const id = `${from}>${to}|${f.pub}`;
  if (inboxBoxes.has(id)) return inboxBoxes.get(id);
  const k = await pairKeys(f.id, f.pub);
  const h = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode('pr-drop-inbox'), info: enc.encode(`pr-drop/inbox/box|${from}>${to}|` + [...k.salt].join(',')) },
    k.hk, { name: 'HMAC', hash: 'SHA-256', length: 256 }, true, ['sign']);
  const s = b64u(await crypto.subtle.exportKey('raw', h));
  inboxBoxes.set(id, s);
  return s;
}
async function inboxKey(f, xid, use = 'file') {
  const k = await pairKeys(f.id, f.pub);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode(xid), info: enc.encode(`pr-drop/inbox/${use}/v1|` + [...k.salt].join(',')) },
    k.hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
// Seal pieces c0..c1-1 of file fi (plain: their bytes), carrying the file's SHA-256 chain along
async function inboxSealPart(key, xid, fi, n, c0, c1, plain, state) {
  const ds = [], cts = [];
  for (let ci = c0; ci < c1; ci++) {
    const a = (ci - c0) * CHUNK, piece = new Uint8Array(plain, a, Math.min(plain.byteLength, a + CHUNK) - a);
    ds.push(crypto.subtle.digest('SHA-256', piece));
    cts.push(crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce(fi, ci), additionalData: inboxAad(xid, fi, ci, n) }, key, piece));
  }
  for (const d of ds) state = await chainFold(state, await d);
  const parts = await Promise.all(cts), body = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { body.set(new Uint8Array(p), o); o += p.byteLength; }
  return { body, state };
}
// ...and the other way: every piece must decrypt (right key, right place) or nothing is kept
async function inboxOpenPart(key, xid, fi, size, n, c0, c1, data, state) {
  const outs = []; let o = 0;
  for (let ci = c0; ci < c1; ci++) {
    const len = inboxCt(size, ci);
    if (o + len > data.byteLength) throw new InboxError('A part from the server is the wrong size.', 'fatal');
    outs.push(crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce(fi, ci), additionalData: inboxAad(xid, fi, ci, n) }, key, data.slice(o, o + len)));
    o += len;
  }
  if (o !== data.byteLength) throw new InboxError('A part from the server is the wrong size.', 'fatal');
  let plains;
  try { plains = await Promise.all(outs); } catch (e) { throw new InboxError('A piece failed its security check, so collecting stopped.', 'fatal'); }
  const plain = new Uint8Array(plains.reduce((a, p) => a + p.byteLength, 0));
  o = 0;
  for (const p of plains) { state = await chainStep(state, p); plain.set(new Uint8Array(p), o); o += p.byteLength; }
  return { plain, state };
}

async function inboxApi(op, secret, { method = 'POST', q = '', body, raw = false } = {}) {
  const headers = {};
  if (secret) headers['x-drop-box'] = secret;
  if (body !== undefined && !raw) headers['content-type'] = 'application/json';
  return fetch(`/api/inbox?op=${op}${q}`, { method, headers, cache: 'no-store', body: body === undefined ? undefined : raw ? body : JSON.stringify(body) });
}
// A few tries with a pause in between; then it's "offline" and waits for the next chance
async function inboxTry(fn) {
  for (let t = 0; ; t++) {
    let r = null;
    try { r = await fn(); } catch (e) { /* no connection */ }
    if (r && r.ok) return r;
    if (r && r.status === 404) throw new InboxError('gone', 'gone');
    if (r && r.status === 507) throw new InboxError("Drop's server has no room for more files from you to them right now (2 GB or 20 sends waiting).", 'fatal');
    if (r && r.status >= 400 && r.status < 500) throw new InboxError(`Drop's server refused it (${r.status}).`, 'fatal');
    if (t >= 3) throw new InboxError('No connection to Drop’s server.');
    await sleep(1500 * 2 ** t);
  }
}
const inboxDel = (box, xid) => inboxTry(() => inboxApi('del', box, { body: { did: xid } })).catch(() => {});

// Checkpoints (IndexedDB 'inboxUp' for sending, 'inboxIn' for collecting), written one at a time
let inboxSaving = Promise.resolve();
function inboxSave(name, xid, entry) { // entry null: forget it
  return (inboxSaving = inboxSaving.catch(() => {}).then(async () => {
    const list = ((await idb.get(name)) || []).filter(e => e.xid !== xid);
    if (entry) list.push(entry);
    await idb.set(name, list.slice(-50));
  }));
}
const inboxList = async name => { await inboxSaving.catch(() => {}); return (await idb.get(name)) || []; };

// ---- sending: upload, then tell them
async function inboxUpload(x) {
  const f = friends[x.fid];
  if (x.inboxBusy || x.dir !== 'out' || !f || f.temp || !x.files || ['done', 'declined', 'cancelled', 'failed'].includes(x.state)) return;
  x.inboxBusy = true; x.viaInbox = true; inboxUpIds.add(x.xid);
  closePc(x); clearTimeout(x.retryTimer); x.retryTimer = null;
  let box = null;
  try {
    if (x.total > INBOX_MAX) throw new InboxError(`Too big to leave on Drop's server (${fmtSize(INBOX_MAX)} at most).`, 'fatal');
    box = await inboxBox(f, me.id, f.id);
    let up = (await inboxList('inboxUp')).find(u => u.xid === x.xid);
    if (!up) { up = { xid: x.xid, fid: x.fid, fi: 0, p: 0, st: b64u(CHAIN0), roots: [], at: Date.now() }; await inboxSave('inboxUp', x.xid, up); }
    if (!x.queued) await enqueue(x); // our own copy, so the upload carries on after Drop is closed
    const key = await inboxKey(f, x.xid);
    x.done = x.meta.slice(0, up.fi).reduce((a, m) => a + m.size, 0) + Math.min(up.p * INBOX_PP * CHUNK, (x.meta[up.fi] || { size: 0 }).size);
    setState(x, 'sending', '');
    let tick = { t: performance.now(), b: x.done };
    for (let fi = up.fi; fi < x.files.length; fi++) {
      const file = x.files[fi], n = chunksOf(file.size), parts = Math.ceil(n / INBOX_PP);
      let state = fi === up.fi ? unb64u(up.st) : CHAIN0;
      for (let p = fi === up.fi ? up.p : 0; p < parts; p++) {
        if (x.state !== 'sending' || !x.viaInbox) { if (['cancelled', 'failed'].includes(x.state)) inboxDel(box, x.xid); return; } // cancelled meanwhile
        const c0 = p * INBOX_PP, c1 = Math.min(n, c0 + INBOX_PP);
        const plain = await file.slice(c0 * CHUNK, Math.min(file.size, c1 * CHUNK)).arrayBuffer();
        const sealed = await inboxSealPart(key, x.xid, fi, n, c0, c1, plain, state);
        await inboxTry(() => inboxApi('part', box, { method: 'PUT', q: `&did=${x.xid}&fi=${fi}&p=${p}`, body: sealed.body, raw: true }));
        state = sealed.state;
        x.done += plain.byteLength;
        up = { ...up, fi, p: p + 1, st: b64u(state) };
        if (p + 1 === parts) up = { ...up, fi: fi + 1, p: 0, st: b64u(CHAIN0), roots: [...up.roots.slice(0, fi), b64u(state)] };
        await inboxSave('inboxUp', x.xid, up);
        const now = performance.now();
        if (now - tick.t > 700) { x.speed = (x.done - tick.b) / ((now - tick.t) / 1000); tick = { t: now, b: x.done }; }
        render();
      }
    }
    if (x.state !== 'sending' || !x.viaInbox) return;
    // Last, the manifest: names, sizes and each file's check. Until it's there the friend sees nothing.
    const man = { v: 1, from: me.id, to: f.id, name: me.name, at: x.at, roots: up.roots,
      files: x.meta.map(m => ({ name: m.name, size: m.size, type: m.type, fmt: m.fmt, ...(m.path ? { path: m.path } : {}) })) };
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(`inbox|${x.xid}|manifest|${me.id}>${f.id}`) }, await inboxKey(f, x.xid, 'meta'), enc.encode(JSON.stringify(man)));
    await inboxTry(() => inboxApi('commit', box, { body: { did: x.xid, meta: { n: b64u(iv), c: b64u(ct) } } }));
    await inboxSave('inboxUp', x.xid, null); inboxUpIds.delete(x.xid);
    x.done = x.total;
    setState(x, 'done', `Uploaded, encrypted. ${nameOf(f)} gets it when they open Drop; you can close yours.`);
    signal(f, { t: 'inbox' }); // their Drop is open after all: it collects now
    if (f.push) ping(f.push, me.id, x.meta.length).then(r => { if (r.gone) { delete f.push; saveFriends(); } });
  } catch (e) {
    if (['done', 'declined', 'cancelled', 'failed'].includes(x.state)) return;
    if (e instanceof InboxError && e.kind !== 'net') { // can't go via the server: back to waiting for them
      x.viaInbox = false; inboxUpIds.delete(x.xid); x.inboxNo = e.kind === 'fatal' ? e.message : '';
      await inboxSave('inboxUp', x.xid, null);
      if (box) inboxDel(box, x.xid);
      setState(x, 'waiting', `${e.kind === 'gone' ? 'The upload was lost on the server.' : e.message} It waits for ${nameOf(f)} to open Drop instead.`);
    } else {
      setState(x, 'waiting', `Upload paused (${(e && e.message) || 'no connection'}). It continues by itself when you're online.`);
    }
  } finally { x.inboxBusy = false; }
}
function inboxRetry() { for (const x of xfers.values()) if (x.dir === 'out' && x.viaInbox && x.state === 'waiting') inboxUpload(x); }
// Uploads cut off when Drop closed: their files come back with the queue (restoreQueue), then carry on
async function inboxBoot() { for (const u of await inboxList('inboxUp')) inboxUpIds.add(u.xid); }
async function inboxResume() {
  for (const u of await inboxList('inboxUp')) {
    const x = xfers.get(u.xid), f = friends[u.fid];
    if (x && x.dir === 'out') { inboxUpload(x); continue; }
    inboxUpIds.delete(u.xid); await inboxSave('inboxUp', u.xid, null); // its files are gone: drop what was uploaded
    if (f) inboxDel(await inboxBox(f, me.id, f.id), u.xid);
  }
}
// Cancelled or failed (on either side): the server copy goes, and so does a half-collected one
async function inboxSettled(x, s) {
  if (s === 'done') return;
  const f = friends[x.fid];
  if (x.dir === 'out') { inboxUpIds.delete(x.xid); await inboxSave('inboxUp', x.xid, null); }
  else { await inboxSave('inboxIn', x.xid, null); for (let i = 0; i < x.meta.length; i++) store.remove(x.xid + '-' + i).catch(() => {}); }
  if (f) await inboxDel(await inboxBox(f, x.dir === 'out' ? me.id : f.id, x.dir === 'out' ? f.id : me.id), x.xid);
}
function inboxCollected(f, m) { // their Drop collected it and checked every file
  const x = xfers.get(m.xid);
  if (x && x.dir === 'out' && x.fid === f.id && x.viaInbox && x.state === 'done') setState(x, 'done', `${nameOf(f)} collected it. Delivered and checked.`);
}
// The transfer card: offer it, say where it is, take it back
function inboxCard(x, c, btn) {
  const f = friends[x.fid];
  if (x.dir !== 'out' || !f || f.temp || f.near) return;
  if (!x.viaInbox && ['waiting', 'lost'].includes(x.state) && x.files) {
    if (x.total > INBOX_MAX) { c.append(el('div', 'x-hint', `Too big to leave on Drop's server (${fmtSize(INBOX_MAX)} at most), so it waits for ${nameOf(f)} here.`)); return; }
    if (x.inboxNo) return; // the server said no already
    btn('Send now', '', () => inboxUpload(x));
    c.append(el('div', 'x-hint', `Send now and close Drop: ${nameOf(f)} gets it when they're back. Until then an encrypted copy waits on Drop's server, which can't read it, for 7 days at most.`));
  } else if (x.viaInbox && x.state === 'done' && !/collected/.test(x.note)) {
    btn('Take back', 'quiet', () => {
      if (!confirm(`Take it back? ${nameOf(f)} won't get it.`)) return;
      signal(f, { t: 'cancel', xid: x.xid });
      setState(x, 'cancelled', "Taken back: deleted from Drop's server.");
    });
  } else if (x.viaInbox && ['sending', 'waiting'].includes(x.state)) {
    c.append(el('div', 'x-hint', `Uploading an encrypted copy to Drop's server. If you close Drop, it carries on next time you open it.`));
  }
}
window.addEventListener('online', () => { inboxRetry(); inboxCollect(); });
setInterval(() => { if (navigator.onLine) inboxRetry(); }, 60000);

// ---- receiving: collect what friends left for us
async function inboxCollect() {
  if (!me || inboxCollecting) return;
  inboxCollecting = true;
  try {
    const fs = Object.values(friends).filter(f => f.confirmed && !f.temp && f.pub);
    if (!fs.length) return;
    const boxes = await Promise.all(fs.map(f => inboxBox(f, f.id, me.id)));
    const r = await inboxApi('list', null, { body: { boxes } });
    if (!r.ok) return;
    const { items } = await r.json();
    for (const it of (items || []).sort((a, b) => a.at - b.at)) {
      const f = fs[it.b];
      if (f && typeof it.did === 'string' && /^[A-Za-z0-9_-]{16}$/.test(it.did)) await inboxReceive(f, boxes[it.b], it).catch(() => {});
    }
  } catch (e) { /* offline, or a site without the inbox */ }
  finally { inboxCollecting = false; }
}
async function inboxReceive(f, box, it) {
  const old = xfers.get(it.did);
  if (old && (old.dir !== 'in' || old.fid !== f.id)) return;
  if (old && ['done', 'failed', 'cancelled'].includes(old.state)) return inboxDel(box, it.did); // collected (or refused) before: the delete didn't go through
  if (old && old.state === 'receiving') return;
  let man;
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(it.meta.n), additionalData: enc.encode(`inbox|${it.did}|manifest|${f.id}>${me.id}`) },
      await inboxKey(f, it.did, 'meta'), unb64u(it.meta.c));
    man = JSON.parse(dec.decode(pt));
  } catch (e) { return inboxDel(box, it.did); } // not from them, or altered: never shown
  if (!man || man.v !== 1 || man.from !== f.id || man.to !== me.id || !Array.isArray(man.files) || !man.files.length || man.files.length > 5000
    || !Array.isArray(man.roots) || man.roots.length !== man.files.length) return inboxDel(box, it.did);
  const meta = man.files.map(o => ({ name: cleanFile(o.name), size: Math.max(0, Math.floor(Number(o.size) || 0)), type: String(o.type || '').slice(0, 100),
    fmt: String(o.fmt || '').slice(0, 40), ...(typeof o.path === 'string' && o.path ? { path: cleanPath(o.path) } : {}) }));
  const total = meta.reduce((a, m) => a + m.size, 0);
  if (meta.reduce((a, m) => a + inboxWire(m), 0) !== it.size) return inboxDel(box, it.did); // parts missing or extra
  // Carry on from what's already on disk (Drop closed while collecting), file by file
  const saved = (await inboxList('inboxIn')).find(e => e.xid === it.did);
  const got = [];
  for (let i = 0; i < meta.length; i++) {
    let g = saved && saved.got && saved.got[i] ? { p: Math.max(0, saved.got[i].p | 0), st: saved.got[i].st, ok: !!saved.got[i].ok } : { p: 0, st: b64u(CHAIN0), ok: false };
    if (g.p || g.ok) {
      let size = -1;
      try { size = (await store.file(it.did + '-' + i, 'x', '')).size; } catch (e) {}
      if (size < (g.ok ? meta[i].size : Math.min(meta[i].size, g.p * INBOX_PP * CHUNK))) g = { p: 0, st: b64u(CHAIN0), ok: false };
    }
    got.push(g);
  }
  const done = got.reduce((a, g, i) => a + (g.ok ? meta[i].size : Math.min(meta[i].size, g.p * INBOX_PP * CHUNK)), 0);
  const x = old || { xid: it.did, dir: 'in', fid: f.id, at: it.at, speed: 0, viaInbox: true };
  Object.assign(x, { fromName: cleanName(man.name) || f.name, meta, total, done, note: '' });
  xfers.set(x.xid, x);
  const entry = { xid: x.xid, fid: f.id, meta, at: it.at, got };
  await inboxSave('inboxIn', x.xid, entry);
  // Will it fit? (the same check as a live offer)
  try {
    const e = navigator.storage && navigator.storage.estimate ? await navigator.storage.estimate() : null;
    if (e && e.quota && e.quota - (e.usage || 0) < (total - done) * 1.05) {
      return setState(x, 'lost', `Needs ${fmtSize(total)}; this browser lets Drop use about ${fmtSize(Math.max(0, e.quota - (e.usage || 0)))} here. Free up space: it waits on Drop's server until ${new Date(it.at + INBOX_LIFE).toLocaleDateString()}.`);
    }
  } catch (e) {}
  setState(x, 'receiving', '');
  try {
    const key = await inboxKey(f, x.xid);
    let tick = { t: performance.now(), b: x.done };
    for (let fi = 0; fi < meta.length; fi++) {
      const g = got[fi], size = meta[fi].size, n = chunksOf(size), parts = Math.ceil(n / INBOX_PP), name = x.xid + '-' + fi;
      if (g.ok) continue;
      await store.open(name, g.p > 0);
      let state = g.p ? unb64u(g.st) : CHAIN0;
      for (let p = g.p; p < parts; p++) {
        if (x.state !== 'receiving') { await store.close(name).catch(() => {}); return; }
        const r = await inboxTry(() => inboxApi('part', box, { method: 'GET', q: `&did=${x.xid}&fi=${fi}&p=${p}` }));
        const c0 = p * INBOX_PP, c1 = Math.min(n, c0 + INBOX_PP);
        const out = await inboxOpenPart(key, x.xid, fi, size, n, c0, c1, await r.arrayBuffer(), state);
        if (x.state !== 'receiving') { await store.close(name).catch(() => {}); return; }
        await store.write(name, c0 * CHUNK, out.plain.buffer);
        await store.flush(name);
        state = out.state; g.p = p + 1; g.st = b64u(state);
        x.done += out.plain.byteLength;
        await inboxSave('inboxIn', x.xid, entry);
        const now = performance.now();
        if (now - tick.t > 700) { x.speed = (x.done - tick.b) / ((now - tick.t) / 1000); tick = { t: now, b: x.done }; }
        render();
      }
      await store.close(name);
      if (b64u(state) !== man.roots[fi]) throw new InboxError(`${meta[fi].name} failed its SHA-256 check, so it wasn't kept.`, 'fatal');
      g.ok = true;
      await inboxSave('inboxIn', x.xid, entry);
    }
    // What actually arrived (read from our own copy, not what the sender said)
    try { const fl = await filesOf(x); for (let i = 0; i < fl.length; i++) x.meta[i].fmt = await sniff(fl[i]); } catch (e) {}
    await rememberReceived(x);
    await inboxSave('inboxIn', x.xid, null);
    setState(x, 'done', 'Received and checked. It was waiting on Drop’s server, encrypted.');
    await inboxDel(box, x.xid); // collected: the server copy goes now
    signal(f, { t: 'collected', xid: x.xid });
    buzz();
    toast(`${nameOf(f)} left you ${meta.length === 1 ? meta[0].name : meta.length + ' files'}. Received and checked.`);
    if (pref('autoSave', false) && !isIOS) { await sleep(500); await saveAll(x, false, true); }
  } catch (e) {
    if (x.state !== 'receiving') return;
    if (e instanceof InboxError && e.kind === 'gone') return setState(x, 'cancelled', `${nameOf(f)} took it back, or it was more than 7 days old.`);
    if (e instanceof InboxError && e.kind === 'fatal') return setState(x, 'failed', e.message); // inboxSettled deletes it everywhere
    if (/quota|space/i.test(`${e && e.name} ${e && e.message}`)) return setState(x, 'lost', `This phone ran out of space for Drop. Free up space: it waits on Drop's server until ${new Date(it.at + INBOX_LIFE).toLocaleDateString()}.`);
    setState(x, 'lost', 'Paused. Collecting continues when you’re online.');
  }
}

// ---------------------------------------------------------------- one-time link or QR
// For someone who isn't a friend: a link that works once, for 30 minutes. Whoever opens it gets
// the files over the same encrypted direct link. Neither side keeps the other as a contact, and
// nothing goes into history.
const LINK = '\u0000link';
const shares = new Map(); // token -> { token, files, until, used }
const liveShares = () => [...shares.values()].filter(s => !s.used && s.until > Date.now());
function sendWithLink() { pickFor = LINK; $('sendTitle').textContent = 'Send with a one-time link'; if (sendSheet.showModal) sendSheet.showModal(); else sendSheet.setAttribute('open', ''); }
function createShare(files) {
  if (!files.length) return;
  const s = { token: rand(12), files, until: Date.now() + 30 * 60 * 1000, used: false };
  shares.set(s.token, s);
  const total = files.reduce((a, f) => a + f.size, 0);
  const url = `${location.origin}/#get=` + b64u(enc.encode(JSON.stringify({ i: me.id, p: me.pub, n: me.name, t: s.token, c: files.length, s: total })));
  s.url = url;
  $('shareQr').innerHTML = qrSvg(url);
  $('shareWhat').textContent = `${files.length === 1 ? files[0].name : files.length + ' files'} · ${fmtSize(total)}`;
  $('shareStatus').textContent = 'Waiting for them to open it. Keep Drop open.';
  $('shareSheet').dataset.token = s.token;
  const sh = $('shareSheet'); if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
}
$('shareCopy').addEventListener('click', async () => {
  const s = shares.get($('shareSheet').dataset.token); if (!s) return;
  try {
    if (navigator.share && (isIOS || isAndroid)) { await navigator.share({ title: `Files from ${me.name}`, url: s.url }); return; }
    await navigator.clipboard.writeText(s.url); toast('Link copied. It works once, for 30 minutes.');
  } catch (e) { if (e.name !== 'AbortError') toast("Couldn't copy the link. Let them scan the code instead."); }
});
$('shareClose').addEventListener('click', () => $('shareSheet').close());
$('shareSheet').addEventListener('close', () => { // closed before anyone opened it: the link stops working
  const s = shares.get($('shareSheet').dataset.token);
  if (s && !s.used) shares.delete(s.token);
});
function giveShare(s, f) {
  s.used = true;
  if ($('shareSheet').open && $('shareSheet').dataset.token === s.token) { $('shareStatus').textContent = `${nameOf(f)} opened it. Sending…`; setTimeout(() => $('shareSheet').open && $('shareSheet').close(), 900); }
  startSend(f, s.files);
  shares.delete(s.token);
}
function parseGet(text) {
  const m = /#get=([A-Za-z0-9_-]+)/.exec(String(text || ''));
  if (!m) return null;
  try { const o = JSON.parse(dec.decode(unb64u(m[1]))); if (typeof o.i === 'string' && typeof o.p === 'string' && typeof o.t === 'string') return o; } catch (e) {}
  return null;
}
async function useGet(o) {
  if (o.i === me.id) { toast('That link is for someone else to open.'); return; }
  if ((await idOf(o.p)) !== o.i) { toast("That link isn't valid."); return; }
  const known = friends[o.i] && friends[o.i].confirmed;
  const f = known ? friends[o.i] : (friends[o.i] = { id: o.i, name: cleanName(o.n) || 'Someone', pub: o.p, confirmed: true, temp: true, added: Date.now() });
  f.getting = Date.now(); // we asked for these: no Accept tap needed
  toast(`Getting ${o.c > 1 ? (o.c | 0) + ' files' : 'a file'} from ${nameOf(f)}…`);
  showTab('xfers');
  for (let i = 0; i < 40 && !relayUp; i++) await sleep(250);
  await signal(f, { t: 'get', token: o.t, name: me.name }, !known);
  setTimeout(() => {
    if (![...xfers.values()].some(x => x.fid === f.id)) toast(`${nameOf(f)}'s Drop didn't answer. The link works once, for 30 minutes, while their Drop is open.`);
  }, 15000);
}
function forgetTemp(fid) {
  const f = friends[fid];
  if (!f || !f.temp) return;
  if ([...xfers.values()].some(x => x.fid === fid && !['done', 'declined', 'cancelled', 'failed'].includes(x.state))) return;
  delete friends[fid]; keyCache.delete(fid);
}

// ---------------------------------------------------------------- nearby: people on the same Wi-Fi
// Phones on one network share one public address. /api/near turns it into a room name (a keyed
// hash: the address itself never leaves the server), and Drop says "I'm here" in that room while
// it's open. Sending to someone nearby always asks them first, with the safety code on both screens.
const nearOn = () => pref('nearby', true);
let nearRooms = [], nearKey = '', nearAt = 0;
const nearTopic = r => 'pr-drop/near/' + r;
const nearPub = o => { for (const r of nearRooms) client.publish(nearTopic(r), JSON.stringify(o)); };
const nearby = new Map(); // id -> { id, pub, name, emoji, seen }
const nearList = () => [...nearby.values()].filter(n => Date.now() - n.seen < 45000 && !(friends[n.id] && friends[n.id].confirmed && !friends[n.id].temp));
// This phone's public address over IPv4 and over IPv6 (either can fail: not every network has both).
// Phones on one Wi-Fi share each address, but one may reach us over IPv4 and another over IPv6.
async function myAddress(url) {
  try {
    const c = new AbortController(), t = setTimeout(() => c.abort(), 3000);
    const r = await fetch(url, { cache: 'no-store', signal: c.signal }); clearTimeout(t);
    return (await r.text()).trim().slice(0, 64);
  } catch (e) { return ''; }
}
async function joinNearby() {
  if (!relayUp || !nearOn()) return;
  try {
    const [v4, v6] = await Promise.all([myAddress('https://api.ipify.org'), myAddress('https://api6.ipify.org')]);
    const r = await fetch('/api/near', { method: 'POST', cache: 'no-store', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ v4, v6 }) });
    const o = await r.json();
    const rooms = (Array.isArray(o.rooms) ? o.rooms : [o.room]).filter(x => typeof x === 'string' && /^[a-f0-9]{16,64}$/.test(x)).slice(0, 3);
    if (!rooms.length) return;
    const key = rooms.slice().sort().join(',');
    if (key !== nearKey) {
      for (const old of nearRooms) if (!rooms.includes(old)) client.unsubscribe && client.unsubscribe(nearTopic(old));
      nearby.clear();
      nearRooms = rooms; nearKey = key;
      for (const x of rooms) client.subscribe(nearTopic(x));
    }
    nearAt = Date.now();
    sayHere(true);
  } catch (e) { /* offline, or an older site */ }
}
function sayHere(join = false) {
  if (!nearRooms.length || !relayUp || document.hidden || !nearOn()) return;
  nearPub({ t: join ? 'join' : 'here', id: me.id, pub: me.pub, name: me.name, ts: Date.now() });
}
setInterval(() => { if (Date.now() - nearAt > 5 * 60 * 1000) joinNearby(); else sayHere(); renderNearby(); }, 20000);
window.addEventListener('online', () => { nearKey = ''; joinNearby(); });
async function onNear(payload) {
  let m; try { m = JSON.parse(dec.decode(payload)); } catch (e) { return; }
  if (!m || m.id === me.id || typeof m.id !== 'string' || typeof m.pub !== 'string' || Math.abs(Date.now() - (m.ts || 0)) > 120000) return;
  if (m.t === 'bye') { nearby.delete(m.id); renderNearby(); return; }
  const known = nearby.get(m.id);
  if (!known || known.pub !== m.pub) { if ((await idOf(m.pub)) !== m.id) return; }
  nearby.set(m.id, { id: m.id, pub: m.pub, name: cleanName(m.name) || 'Someone', seen: Date.now() });
  if (m.t === 'join') sayHere(); // say hello back so they see us at once
  renderNearby();
}
function nearFriend(n) {
  if (friends[n.id] && friends[n.id].confirmed) return friends[n.id];
  return friends[n.id] = { id: n.id, name: n.name, pub: n.pub, confirmed: true, temp: true, near: true, added: Date.now() };
}
let nearSig = '';
function renderNearby() {
  const card = $('nearCard'); if (!card) return;
  const list = nearOn() ? nearList() : [];
  const sig = JSON.stringify(list.map(n => [n.id, n.name]));
  card.hidden = !nearOn();
  $('nearEmpty').hidden = !!list.length;
  if (addSheet.open) renderAddNear();
  if (sig === nearSig) return;
  nearSig = sig;
  const box = $('nearList'); box.textContent = '';
  for (const n of list) {
    const b = el('button', 'q-item'); b.type = 'button';
    const a = el('span', 'avatar near'); a.textContent = n.name.trim().charAt(0).toUpperCase() || '?';
    b.append(a, el('span', '', n.name));
    b.addEventListener('click', () => { tap(); openSend(nearFriend(n)); });
    box.append(b);
  }
}
$('nearRefresh').addEventListener('click', async () => {
  const b = $('nearRefresh'); if (b.classList.contains('spin')) return;
  tap(); b.classList.add('spin');
  nearKey = ''; nearby.clear(); nearSig = ''; renderNearby();
  await joinNearby();
  setTimeout(() => b.classList.remove('spin'), 1500);
});
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { if (relayUp) nearPub({ t: 'bye', id: me.id, pub: me.pub, ts: Date.now() }); }
  else sayHere(true);
});
$('prefNearby').checked = nearOn();
$('prefNearby').addEventListener('change', e => {
  setPref('nearby', e.target.checked);
  if (!e.target.checked && relayUp) nearPub({ t: 'bye', id: me.id, pub: me.pub, ts: Date.now() });
  if (e.target.checked) { nearKey = ''; joinNearby(); }
  nearSig = ''; renderNearby();
});

// ---------------------------------------------------------------- a plain picker: one of these people
function pickFrom(title, list, onPick) {
  $('pickFriendTitle').textContent = title; $('pickFriendNote').textContent = '';
  const box = $('pickFriendList'); box.textContent = '';
  for (const f of list) {
    const b = el('button', 'lrow'); b.type = 'button';
    const t = el('span', 'row-text'); t.append(el('b', '', nameOf(f)), el('small', '', online(f.id) ? 'Has Drop open' : 'Not open right now'));
    b.append(avatarOf(f), t, icon('chev', 'chev'));
    b.addEventListener('click', () => { $('pickFriendSheet').close(); onPick(f); });
    box.append(b);
  }
  const sh = $('pickFriendSheet'); if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
}

// ---------------------------------------------------------------- my devices
// "Link my other device" shows a code that marks both devices as yours. Files between your own
// devices come in without the Accept tap, and they show as Me in Quick send.
$('linkMine').addEventListener('click', () => {
  invite = { token: rand(12), until: Date.now() + 10 * 60 * 1000, mine: true };
  try { $('myQr').innerHTML = qrSvg(inviteUrl()); } catch (e) {}
  $('addTitle').textContent = 'Link my other device';
  $('myCodeName').textContent = `Scan this with your other device's Drop`;
});
addSheet.addEventListener('close', () => { $('addTitle').textContent = 'Add a friend'; });

// ---------------------------------------------------------------- ask for files
// "Ask Riya for the trip photos": an encrypted request (and a ping, and a line in our mailbox note
// if her Drop is closed). She gets a card with Choose files; what she sends comes in without Accept.
let asksOut = {}, asksIn = {}, asksDone = []; // rid -> { rid, fid, text, at }
const cleanText = t => String(t || '').replace(/[\u0000-\u001f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);
const saveAsks = () => idb.set('asks', { out: asksOut, in: asksIn, done: asksDone.slice(-200) });
(async () => { const a = (await idb.get('asks')) || {}; asksOut = a.out || {}; asksIn = a.in || {}; asksDone = a.done || []; renderAsks(); })();
let askFor = null;
function openAsk(f) {
  askFor = f;
  $('askTitle').textContent = `Ask ${nameOf(f)} for files`;
  $('askText').value = '';
  $('askHint').textContent = `${nameOf(f)} gets ${f.push ? 'a notification' : 'a card in Drop'} with a button to choose files. What they send comes straight in, no Accept needed.`;
  const sh = $('askSheet'); if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
  setTimeout(() => $('askText').focus(), 150);
}
$('friendAsk').addEventListener('click', () => { const f = friends[editing && editing.id]; $('friendSheet').close(); if (f) openAsk(f); });
document.querySelectorAll('#askChips .chip').forEach(c => c.addEventListener('click', () => { $('askText').value = c.textContent; $('askText').focus(); }));
$('askClose').addEventListener('click', () => $('askSheet').close());
$('askForm').addEventListener('submit', e => { e.preventDefault(); $('askSend').click(); });
$('askSend').addEventListener('click', async () => {
  const f = askFor, text = cleanText($('askText').value) || 'some files';
  if (!f) return;
  const a = { rid: rand(9), fid: f.id, text, at: Date.now() };
  asksOut[a.rid] = a; saveAsks(); renderAsks();
  $('askSheet').close();
  await signal(f, { t: 'ask', rid: a.rid, text });
  leavePushAddress(); // in our note too, in case their Drop is closed
  if (!online(f.id) && f.push) ping(f.push, me.id, 1, 'ask');
  toast(`Asked ${nameOf(f)} for ${text}. It comes straight in when they send it.`);
  showTab('xfers');
});
function gotAsk(f, m, quiet) {
  if (!m || typeof m.rid !== 'string' || asksIn[m.rid] || asksDone.includes(m.rid) || Date.now() - (m.at || Date.now()) > 3 * 864e5) return;
  asksIn[m.rid] = { rid: m.rid, fid: f.id, text: cleanText(m.text) || 'some files', at: m.at || Date.now() };
  saveAsks(); renderAsks();
  notice('ask-' + m.rid, f.id, 'down', `Asks you for ${asksIn[m.rid].text}`, 'xfers');
  if (!quiet) { buzz(); toast(`${nameOf(f)} asks you for ${asksIn[m.rid].text}.`); }
  if (!document.querySelector('dialog[open]')) showTab('xfers');
}
function askClosed(f, m) { // they cancelled their ask, or we said Not now (their side)
  const a = asksIn[m.rid] || asksOut[m.rid];
  if (!a || a.fid !== f.id) return;
  noticeDrop('ask-' + m.rid);
  if (asksOut[m.rid] && m.t === 'askno') toast(`${nameOf(f)} can't send ${a.text} right now.`);
  delete asksIn[m.rid]; delete asksOut[m.rid]; asksDone.push(m.rid); saveAsks(); renderAsks(); leavePushAddress();
}
function answeredAsk(a) { noticeDrop('ask-' + a.rid); delete asksIn[a.rid]; asksDone.push(a.rid); saveAsks(); renderAsks(); }
function renderAsks() {
  const inBox = $('xInAsk'), outBox = $('xOutAsk'); if (!inBox) return;
  inBox.textContent = ''; outBox.textContent = '';
  for (const a of Object.values(asksIn)) {
    const f = friends[a.fid]; if (!f) continue;
    const c = el('div', 'card ask-card mine');
    const r = el('span', 'round accent'); r.append(icon('down'));
    const t = el('span', 'row-text'); t.append(el('b', '', `${nameOf(f)} asks for: ${a.text}`), el('small', '', 'Choose the files and they go straight to them.'));
    const row = el('div', 'x-actions');
    const go = el('button', 'btn', 'Choose files'); go.type = 'button';
    go.addEventListener('click', () => { a.answering = true; openSend(f); $('sendTitle').textContent = `For ${nameOf(f)}: ${a.text}`; });
    const no = el('button', 'btn quiet', 'Not now'); no.type = 'button';
    no.addEventListener('click', () => { signal(f, { t: 'askno', rid: a.rid }); delete asksIn[a.rid]; asksDone.push(a.rid); saveAsks(); renderAsks(); });
    row.append(go, no); c.append(r, t, row); inBox.append(c);
  }
  for (const a of Object.values(asksOut)) {
    const f = friends[a.fid]; if (!f) continue;
    const c = el('div', 'card ask-card');
    const r = el('span', 'round'); r.append(icon('clock'));
    const t = el('span', 'row-text'); t.append(el('b', '', `Asked ${nameOf(f)} for: ${a.text}`), el('small', '', 'Waiting for them to send it. It comes in without Accept.'));
    const x = el('button', 'btn quiet', 'Cancel'); x.type = 'button';
    x.addEventListener('click', () => { signal(f, { t: 'askx', rid: a.rid }); delete asksOut[a.rid]; saveAsks(); renderAsks(); leavePushAddress(); });
    c.append(r, t, x); outBox.append(c);
  }
  if (inBox.childElementCount) $('noIn').hidden = true;
  if (outBox.childElementCount) $('noOut').hidden = true;
}
// After Choose files, the next send to that friend answers the ask (even if the picker took a while)

// ---------------------------------------------------------------- groups
// A name and some friends, kept on this phone. Sending to a group starts one transfer per person
// (each their own encrypted copy); a group card shows who has it.
let groups = {}; // gid -> { gid, name, members: [fid] }
(async () => { groups = (await idb.get('groups')) || {}; quickSig = ''; friendsSig = ''; if (me) render(); })();
const saveGroups = () => { friendsSig = ''; vaultSoon(); return idb.set('groups', groups); };
let editingGroup = null;
const groupPicked = new Set();
function openGroup(g = null) {
  editingGroup = g; groupPicked.clear();
  if (g) g.members.forEach(id => groupPicked.add(id));
  $('groupTitle').textContent = g ? `Edit ${g.name}` : 'New group';
  $('groupName').value = g ? g.name : '';
  $('groupDelete').hidden = !g;
  const box = $('groupPeople'); box.textContent = '';
  const fs = confirmedFriends().filter(f => !f.mine);
  for (const f of fs) {
    const b = el('button', 'ss-p' + (groupPicked.has(f.id) ? ' on' : '')); b.type = 'button';
    const tick = el('span', 'ss-tick'); tick.append(icon('check'));
    b.append(avatarOf(f), tick, el('span', '', nameOf(f)));
    b.addEventListener('click', () => { tap(); if (groupPicked.has(f.id)) groupPicked.delete(f.id); else groupPicked.add(f.id); b.classList.toggle('on', groupPicked.has(f.id)); });
    box.append(b);
  }
  $('groupHint').textContent = fs.length ? 'One tap on the group sends to everyone in it. Each person gets their own encrypted copy.' : 'Add some friends first, then make a group.';
  const sh = $('groupSheet'); if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
}
$('newGroupBtn').addEventListener('click', () => { tap(); openGroup(); });
$('groupClose').addEventListener('click', () => $('groupSheet').close());
$('groupSave').addEventListener('click', () => {
  const name = cleanName($('groupName').value).slice(0, 30);
  if (!name) { toast('Give the group a name.'); return; }
  if (groupPicked.size < 2) { toast('Pick at least two people.'); return; }
  const g = editingGroup || { gid: rand(6) };
  g.name = name; g.members = [...groupPicked];
  groups[g.gid] = g; saveGroups();
  $('groupSheet').close(); quickSig = ''; render();
  toast(`${name} saved. Tap it in Quick send to send to everyone.`);
});
$('groupDelete').addEventListener('click', () => {
  if (!editingGroup || !confirm(`Delete the group ${editingGroup.name}? Nobody is removed as a friend.`)) return;
  delete groups[editingGroup.gid]; saveGroups(); $('groupSheet').close(); quickSig = ''; render();
});
function openSendGroup(g) {
  pickFor = 'g:' + g.gid;
  $('sendTitle').textContent = `Send to ${g.name} (${g.members.filter(id => friends[id]).length})`;
  if (sendSheet.showModal) sendSheet.showModal(); else sendSheet.setAttribute('open', '');
}
function sendToGroup(g, files) {
  if (!g) return;
  const people = g.members.map(id => friends[id]).filter(f => f && f.confirmed);
  if (!people.length) { toast(`Nobody in ${g.name} is a friend any more.`); return; }
  const batch = { id: rand(6), gid: g.gid, name: g.name, at: Date.now() };
  for (const f of people) startSend(f, files, { batch });
  toast(`Sending to ${g.name}: ${people.length} people.`);
}
// Hold a group's tile to edit it
document.addEventListener('contextmenu', e => {
  const t = e.target.closest('#quick .q-item'); if (!t) return;
  const g = Object.values(groups).find(x => t.title.startsWith(`Send to ${x.name} (`)); if (!g) return;
  e.preventDefault(); openGroup(g);
});
(() => { // a long press on touch screens (iOS has no contextmenu event)
  let timer = null;
  document.addEventListener('touchstart', e => {
    const t = e.target.closest && e.target.closest('#quick .q-item'); if (!t) return;
    const g = Object.values(groups).find(x => t.title.startsWith(`Send to ${x.name} (`)); if (!g) return;
    timer = setTimeout(() => { timer = 'fired'; openGroup(g); }, 550);
  }, { passive: true });
  const stop = e => { if (timer === 'fired') { e.preventDefault && e.cancelable && e.preventDefault(); } clearTimeout(timer); timer = null; };
  document.addEventListener('touchend', stop); document.addEventListener('touchmove', () => { clearTimeout(timer); timer = null; }, { passive: true });
})();
// Group cards in Outgoing: who has it
function renderGroupSends() {
  const box = $('xOutGroups'); if (!box) return;
  const batches = new Map();
  for (const x of xfers.values()) if (x.dir === 'out' && x.batch) {
    const b = batches.get(x.batch.id) || { ...x.batch, xs: [] }; b.xs.push(x); batches.set(x.batch.id, b);
  }
  const sig = JSON.stringify([...batches.values()].map(b => [b.id, b.xs.map(x => x.state)]));
  if (sig === renderGroupSends.sig) return;
  renderGroupSends.sig = sig;
  box.textContent = '';
  for (const b of [...batches.values()].sort((p, q) => q.at - p.at)) {
    const got = b.xs.filter(x => x.state === 'done').length;
    const c = el('div', 'card group-card');
    const head = el('div', 'x-head');
    head.append(el('b', '', `To ${b.name}`), el('small', '', `${got} of ${b.xs.length} received`));
    const ms = el('div', 'g-members');
    for (const x of b.xs) {
      const st = x.state === 'done' ? 'ok' : ['failed', 'declined', 'cancelled'].includes(x.state) ? 'bad' : ['sending', 'connecting'].includes(x.state) ? 'go' : '';
      const m = el('span', 'g-m ' + st);
      m.append(el('i', '', st === 'ok' ? '\u2713' : st === 'bad' ? '\u2715' : st === 'go' ? '\u2191' : '\u2026'), el('span', '', nameOf(friends[x.fid] || { name: x.fromName })));
      ms.append(m);
    }
    c.append(head, ms);
    if (b.xs.every(x => ['done', 'failed', 'declined', 'cancelled'].includes(x.state))) {
      const clr = el('button', 'btn quiet', 'Clear'); clr.type = 'button'; clr.style.justifySelf = 'start';
      clr.addEventListener('click', () => { for (const x of b.xs) xfers.delete(x.xid); renderGroupSends.sig = ''; render(); });
      c.append(clr);
    }
    box.append(c);
  }
  if (batches.size) $('noOut').hidden = true;
}
// The Friends list gets the groups too
function renderGroupRows() {
  const list = $('friends'); if (!list) return;
  list.querySelectorAll('.group-row').forEach(n => n.remove());
  for (const g of Object.values(groups)) {
    const li = el('li', 'friend group-row');
    const inner = el('div', 'f-inner');
    const a = el('span', 'avatar grp'); a.append(icon('group'));
    const info = el('div', 'who');
    info.append(el('b', '', g.name), el('small', '', g.members.map(id => friends[id] ? nameOf(friends[id]) : null).filter(Boolean).join(', ') || 'No members'));
    info.addEventListener('click', () => openGroup(g)); a.addEventListener('click', () => openGroup(g));
    const send = el('button', 'btn small', 'Send'); send.addEventListener('click', () => openSendGroup(g));
    inner.append(a, info, send); li.append(inner); list.prepend(li);
  }
}

// ================================================================ SEND TO EVERYONE NEARBY
// One tap sends the chosen files to every Drop user on the same Wi-Fi (a class, an office, a
// party), or to several people ticked in the list. Nothing about a transfer changes: each person
// gets their own encrypted transfer (startSend, as sendToGroup does), sees the safety code and must
// accept for themselves. Nearby strangers are never auto-accepted. What this section adds is pacing,
// so a class of 30 doesn't swamp the sender's phone:
//  - at most MANY_ASK people are being asked (and haven't answered) at once. Someone who hasn't
//    answered within MANY_ASK_SLOW stops holding up the line (their offer stays open), so everyone
//    gets asked in the end.
//  - at most MANY_SEND transfers move bytes at once (over all batches together). The others who accepted wait, connected, "in
//    line" (manyGate). Each transfer reads its own slices of the File as it goes (pump), so nothing
//    is copied or held whole in memory; nearby people are temporary contacts, so nothing is copied
//    into storage either (enqueue skips them).
//  - one combined card in Outgoing ("Sent to 7 of 12, 2 declined, 3 waiting"); tap it for each
//    person, with their safety code and their own Cancel / Try again.
//  - "Everyone nearby" also asks people who open Drop on the same Wi-Fi in the next MANY_JOIN.
//    People who leave before being asked are skipped. Cancel all stops everything.
// Receivers can decline everything from one nearby sender in one tap, which also turns away that
// sender's further offers until Drop is reopened (Nearby can be turned off in Settings too).
// Hooks elsewhere, each marked "many:": friendPicker's nearby page, openScanShare and ssSend,
// deliver(), sendOffer's ch.onopen (the gate), render() (per-person cards hidden, combined card
// drawn), card() (Decline all), onOffer (turned-away senders), accept() (the receiver's "in line" note).

// ---- many:pure-begin (no DOM, no app state: tools/test-many.mjs runs this part in Node)
var MANY_SEND = 3, MANY_ASK = 10, MANY_ASK_SLOW = 30000, MANY_JOIN = 5 * 60 * 1000, MANY_MAX = 100;
var MANY_DONE = ['done', 'declined', 'cancelled', 'failed'];
// Where one person stands. p.status: 'queued' (not asked yet), 'asked', 'left' (gone before being
// asked), 'skipped' (cancelled before being asked) or 'failed' (couldn't start); x: their transfer, once there is one.
function manyStatus(p, x) {
  if (!x) return p.status;
  if (MANY_DONE.includes(x.state)) return x.state;
  if (x.state === 'lost') return x.answered ? 'paused' : 'asked';
  if (x.manyHeld) return 'line'; // accepted, waiting for a free slot
  if (x.state === 'sending' || (x.answered && x.state === 'connecting')) return 'sending';
  return 'asked'; // connecting or waiting: their phone shows the offer
}
// How many of a batch's transfers are moving bytes, and how many people are thinking about it
function manyLoad(b, xOf, now, slow = MANY_ASK_SLOW) {
  let active = 0, asking = 0;
  for (const p of b.people) {
    const x = xOf(p);
    if (!x) { if (p.status === 'asked' && now - p.askedAt < slow) asking++; continue; } // being set up right now
    if (MANY_DONE.includes(x.state) || x.state === 'lost' || x.manyHeld) continue;
    if (x.manyGo) active++;
    else if (!x.answered && now - p.askedAt < slow) asking++;
  }
  return { active, asking };
}
// What to do next in one batch: who to ask now, which accepted transfers may start moving bytes,
// who left before being asked, and who couldn't be started. xOf(p): their transfer or null; here(p):
// still on the Wi-Fi; load: what all batches together are doing (the limits are for the whole
// phone, so two batches share them), counted up here as slots are given out.
function manyPlan(b, xOf, here, now, load = manyLoad(b, xOf, now)) {
  const held = [], go = [], ask = [], left = [], stale = [];
  for (const p of b.people) {
    const x = xOf(p);
    if (!x) { if (p.status === 'asked' && now - p.askedAt >= MANY_ASK_SLOW) stale.push(p); }
    else if (x.manyHeld && x.state !== 'lost' && !MANY_DONE.includes(x.state)) held.push(x);
  }
  held.sort((a, c) => a.manyHeldAt - c.manyHeldAt); // first to accept, first served
  for (const x of held) if (load.active < MANY_SEND) { load.active++; go.push(x); }
  if (!b.cancelled) for (const p of b.people) {
    if (p.status !== 'queued') continue;
    if (!here(p)) left.push(p);
    else if (load.asking < MANY_ASK) { load.asking++; ask.push(p); }
  }
  return { ask, go, left, stale };
}
// The combined line: "Sent to 7 of 12, 2 declined, 3 waiting"
function manySummary(sts) {
  const c = { total: sts.length, done: 0, declined: 0, failed: 0, cancelled: 0, skipped: 0, sending: 0, line: 0, paused: 0, asked: 0, queued: 0, left: 0 };
  for (const s of sts) c[s] = (c[s] || 0) + 1;
  c.waiting = c.asked + c.queued + c.line + c.paused;
  c.finished = c.waiting + c.sending === 0;
  const parts = [`Sent to ${c.done} of ${c.total}`];
  if (c.sending) parts.push(`${c.sending} sending`);
  if (c.declined) parts.push(`${c.declined} declined`);
  if (c.waiting) parts.push(`${c.waiting} waiting`);
  if (c.failed) parts.push(`${c.failed} failed`);
  if (c.cancelled + c.skipped) parts.push(`${c.cancelled + c.skipped} cancelled`);
  if (c.left) parts.push(`${c.left} left`);
  c.text = parts.join(', ');
  return c;
}
// "Everyone nearby": people who opened Drop on the Wi-Fi since are asked too, for a while
const manyJoinOpen = (b, now) => b.everyone && !b.cancelled && !b.noJoin && now - b.at <= MANY_JOIN && b.people.length < MANY_MAX;
function manyJoiners(b, present, now) {
  if (!manyJoinOpen(b, now)) return [];
  const have = new Set(b.people.map(p => p.id));
  return present.filter(n => !have.has(n.id)).slice(0, Math.max(0, MANY_MAX - b.people.length));
}
// Who is still on the Wi-Fi. Not nearList: that hides friends, and someone who became a friend while
// waiting for their turn hasn't left.
function manyHere(all, now) {
  const ids = new Set();
  for (const n of all) if (now - n.seen < 45000) ids.add(n.id);
  return ids;
}
// ---- many:pure-end

var manyBatches = new Map(); // id -> { id, everyone, files, at, people: [{ id, name, pub, status, askedAt }], cancelled, noJoin, open, joined }
var manyPending = new Map(); // 'm:…' -> { people, everyone }: picked in Send to… before the files
var manyMuted = new Set();   // receiving: nearby senders whose offers we turn away (until Drop reopens)
var manyTimer = null, manyTick = null, manySig = '';
const manyHidden = x => !!(x && x.many && manyBatches && manyBatches.has(x.many));

function sendToMany(people, files, everyone = false) {
  files = [...files];
  if (!files.length) return;
  const seen = new Set();
  people = people.filter(n => n && n.id && n.pub && n.id !== me.id && !seen.has(n.id) && seen.add(n.id)).slice(0, MANY_MAX);
  if (!people.length) { toast('Nobody with Drop open on your Wi-Fi right now. Ask them to open Drop on the same network.'); return; }
  if (people.length === 1 && !everyone) { startSend(nearFriend(people[0]), files); return; }
  const b = { id: rand(8), everyone: !!everyone, files, at: Date.now(), cancelled: false, noJoin: false, open: false, joined: 0,
    people: people.map(n => ({ id: n.id, name: n.name, pub: n.pub, status: 'queued', askedAt: 0 })) };
  manyBatches.set(b.id, b);
  toast(`Sending to ${people.length} people nearby. Each one checks the safety code and accepts on their phone.`);
  showTab('xfers');
  manyStep(); render();
}
// Picked people (or everyone) before choosing the files: the Send sheet delivers to 'm:…'
function manyChoose(people, files, everyone) {
  if (files) { sendToMany(people, files, everyone); return; }
  const key = 'm:' + rand(6);
  manyPending.clear(); manyPending.set(key, { people, everyone });
  pickFor = key;
  $('sendTitle').textContent = everyone ? `Send to everyone nearby (${people.length})` : `Send to ${people.length} people nearby`;
  if (sendSheet.showModal) sendSheet.showModal(); else sendSheet.setAttribute('open', '');
}
function manyDeliver(key, files) {
  const p = manyPending.get(key);
  if (!p) { toast('Pick who gets it first.'); return; }
  sendToMany(p.everyone ? nearList() : p.people, files, p.everyone); // everyone: whoever is here now
}
// Each batch's transfers, newest per person (one pass over all transfers)
function manyIndex() {
  const ix = new Map();
  for (const x of xfers.values()) if (x.dir === 'out' && x.many) {
    let m = ix.get(x.many); if (!m) ix.set(x.many, m = new Map());
    const had = m.get(x.fid); if (!had || had.at <= x.at) m.set(x.fid, x);
  }
  return ix;
}
const manySoon = () => { if (!manyTimer) manyTimer = setTimeout(manyStep, 60); };
function manyStep() {
  manyTimer = null;
  const ix = manyIndex(), now = Date.now(), present = nearOn() ? nearList() : [];
  const here = manyHere(nearOn() ? nearby.values() : [], now);
  let busy = false;
  const load = { active: 0, asking: 0 }; // over all batches: they share one phone's upload
  for (const b of manyBatches.values()) {
    const xs = ix.get(b.id) || new Map(), l = manyLoad(b, p => xs.get(p.id) || null, now);
    load.active += l.active; load.asking += l.asking;
  }
  for (const b of manyBatches.values()) {
    const xs = ix.get(b.id) || new Map();
    if (b.cancelled) { for (const x of xs.values()) if (!MANY_DONE.includes(x.state)) manyStop(x); continue; } // one that was still being set up
    for (const n of manyJoiners(b, present, now)) { b.people.push({ id: n.id, name: n.name, pub: n.pub, status: 'queued', askedAt: 0 }); b.joined++; }
    const plan = manyPlan(b, p => xs.get(p.id) || null, p => here.has(p.id), now, load);
    for (const p of plan.left) p.status = 'left';
    for (const p of plan.stale) p.status = 'failed'; // startSend couldn't even start
    for (const p of plan.ask) { p.status = 'asked'; p.askedAt = now; startSend(nearFriend(p), b.files, { many: b.id, temp: true }); } // temp: never copied to storage, even if they're a friend by now
    for (const x of plan.go) manyRelease(x);
    const sum = manySummary(b.people.map(p => manyStatus(p, xs.get(p.id))));
    if (!sum.finished || manyJoinOpen(b, now)) busy = true;
    else notice('many-' + b.id, '', 'group', sum.text, 'xfers', 'People nearby'); // the bell
  }
  if (busy && !manyTick) manyTick = setInterval(() => { manySoon(); renderMany(); }, 2000); // slow asks, people leaving
  if (!busy && manyTick) { clearInterval(manyTick); manyTick = null; }
}
// many: the gate (sendOffer's ch.onopen). An accepted transfer in a batch waits here for a free slot.
function manyGate(x, ch, go) {
  if (!manyHidden(x)) return go();
  x.manyGo = false; x.manyHeld = true; x.manyHeldAt = Date.now(); x.manyRun = { ch, go };
  try { ch.send(JSON.stringify({ t: 'line', wait: 1 })); } catch (e) {} // their card says why nothing moves yet
  setState(x, 'connecting', 'Accepted. In line: sending to a few people at a time…');
  manySoon();
}
function manyRelease(x) {
  const r = x.manyRun; x.manyHeld = false; x.manyRun = null;
  if (!r || x.ch !== r.ch || r.ch.readyState !== 'open' || MANY_DONE.includes(x.state)) return; // the link went: a new one comes back through the gate
  x.manyGo = true;
  try { r.ch.send(JSON.stringify({ t: 'line', wait: 0 })); } catch (e) {}
  r.go();
}
function manyStop(x) {
  const f = friends[x.fid];
  if (f) signal(f, { t: 'cancel', xid: x.xid }, !!f.temp);
  x.manyHeld = false; x.manyRun = null;
  closePc(x); setState(x, 'cancelled');
}
function manyCancel(b) {
  b.cancelled = true;
  const xs = manyIndex().get(b.id) || new Map();
  for (const p of b.people) {
    const x = xs.get(p.id);
    if (!x) { if (p.status === 'queued' || p.status === 'asked') p.status = 'skipped'; }
    else if (!MANY_DONE.includes(x.state)) manyStop(x);
  }
  manySig = ''; render();
}
function manyClear(b) {
  for (const x of xfers.values()) if (x.many === b.id) xfers.delete(x.xid);
  manyBatches.delete(b.id); manySig = ''; render();
}

// The combined card in Outgoing (many: called from render)
function renderMany() {
  const anchor = $('xOutGroups'); if (!anchor || !manyBatches) return;
  let box = $('xOutMany');
  if (!box) { box = el('div', 'xlist'); box.id = 'xOutMany'; anchor.before(box); }
  if (manyBatches.size) manySoon();
  const ix = manyIndex(), now = Date.now();
  const bs = [...manyBatches.values()].sort((p, q) => q.at - p.at).map(b => {
    const xs = ix.get(b.id) || new Map();
    const ps = b.people.map(p => { const x = xs.get(p.id) || null; return { p, x, st: manyStatus(p, x) }; });
    return { b, ps, sum: manySummary(ps.map(o => o.st)), joining: manyJoinOpen(b, now) };
  });
  const sig = JSON.stringify(bs.map(o => [o.b.id, o.b.open, o.b.cancelled, o.joining, o.sum.text,
    o.b.open ? o.ps.map(({ p, x, st }) => [p.id, st, x && x.note, x && x.safety]) : 0]));
  if (sig !== manySig) {
    manySig = sig; box.textContent = '';
    for (const o of bs) box.append(manyCard(o));
  }
  for (const o of bs) manyProgress(o); // bars and percentages, in place
  if (bs.length) $('noOut').hidden = true;
}
const MANY_TEXT = { queued: 'In line to be asked', left: 'Left the Wi-Fi before being asked', skipped: 'Not sent', failed: "Couldn't start sending" };
function manyCard({ b, ps, sum, joining }) {
  const c = el('div', 'card many-card'), size = b.files.reduce((a, f) => a + f.size, 0);
  const head = el('button', 'many-head'); head.type = 'button';
  const t = el('span', 'row-text');
  t.append(el('b', '', b.everyone ? `To everyone nearby (${sum.total})` : `To ${sum.total} people nearby`),
    el('small', '', `${b.files.length === 1 ? b.files[0].name : b.files.length + ' files'} · ${fmtSize(size)} each`));
  head.append(t, icon('chev', 'chev' + (b.open ? ' open' : '')));
  head.addEventListener('click', () => { tap(); b.open = !b.open; manySig = ''; renderMany(); });
  const s = el('div', 'many-sum', sum.text);
  const bar = el('div', 'bar'); bar.append(el('i'));
  c.append(head, s, bar);
  b.ui = { s, fill: bar.firstChild, rows: new Map() };
  if (joining) c.append(el('div', 'x-hint', 'People who open Drop on this Wi-Fi in the next few minutes are asked too.'));
  if (b.open) {
    const list = el('div', 'many-people');
    for (const { p, x, st } of ps) {
      const r = el('div', 'many-p ' + st);
      const a = el('span', 'avatar near'); a.textContent = (p.name || '?').trim().charAt(0).toUpperCase() || '?';
      const who = el('div', 'who'), small = el('small', 'x-status', x ? statusText(x) : MANY_TEXT[st] || '');
      who.append(el('b', '', p.name || 'Someone'), small);
      r.append(a, who);
      if (x && x.safety && !MANY_DONE.includes(x.state)) { const sc = el('span', 'many-code'); sc.append(el('small', '', 'Safety code'), el('b', '', x.safety)); r.append(sc); }
      const acts = el('div', 'many-acts');
      const btn = (text, fn) => { const k = el('button', 'btn small quiet', text); k.type = 'button'; k.addEventListener('click', e => { e.stopPropagation(); tap(); fn(); }); acts.append(k); };
      if (x && (x.state === 'lost' || x.state === 'waiting')) btn('Try again', () => sendOffer(x));
      if (x && !MANY_DONE.includes(x.state)) btn('Cancel', () => manyStop(x));
      if (!x && p.status === 'queued') btn('Skip', () => { p.status = 'skipped'; manySig = ''; render(); });
      if (acts.childElementCount) r.append(acts);
      list.append(r);
      b.ui.rows.set(p.id, { x, small });
    }
    c.append(list);
  }
  const row = el('div', 'x-actions');
  const btn = (text, cls, fn) => { const k = el('button', 'btn ' + cls, text); k.type = 'button'; k.addEventListener('click', () => { tap(); fn(); }); row.append(k); };
  btn(b.open ? 'Hide people' : 'Show people', 'quiet', () => { b.open = !b.open; manySig = ''; renderMany(); });
  if (!sum.finished && !b.cancelled) btn('Cancel all', 'quiet', () => { if (confirm(`Stop sending to everyone in this send? ${sum.done ? 'Those who already have it keep it.' : ''}`)) manyCancel(b); });
  if (joining) btn("Don't ask newcomers", 'quiet', () => { b.noJoin = true; manySig = ''; render(); });
  if (sum.finished) btn('Clear', 'quiet', () => manyClear(b));
  c.append(row);
  return c;
}
function manyProgress({ b, ps }) {
  if (!b.ui) return;
  let done = 0, total = 0; // of everyone who may still get it, so one finished person isn't a full bar
  const size = b.files.reduce((a, f) => a + f.size, 0) || 1; // empty files still count as sent
  for (const { x, st } of ps) {
    if (['declined', 'failed', 'cancelled', 'skipped', 'left'].includes(st)) continue;
    total += size; done += st === 'done' ? size : Math.min((x && x.done) || 0, size);
  }
  b.ui.fill.style.width = (total ? Math.round(100 * done / total) : 0) + '%';
  for (const [, r] of b.ui.rows) if (r.x) { const tx = statusText(r.x); if (r.small.textContent !== tx) r.small.textContent = tx; }
}

// Send to… → People near me (many: friendPicker): "Everyone nearby (N)" and "Pick several…"
function manyNearRows(ns, ctx) {
  if (ns.length < 2) return [];
  return [
    ctx.row(ctx.round('group', 'blue'), `Everyone nearby (${ns.length})`, 'Each person checks the safety code and accepts',
      () => { ctx.close(); manyChoose(nearList(), ctx.files, true); }),
    ctx.row(ctx.round('check', 'green'), 'Pick several…', 'Tick the people who should get it', () => manyPickPage(ns, ctx)),
  ];
}
function manyPickPage(ns, ctx) {
  const picked = new Set();
  const go = el('button', 'btn many-go', 'Tick the people'); go.type = 'button'; go.disabled = true;
  const label = () => { go.disabled = !picked.size; go.textContent = !picked.size ? 'Tick the people' : picked.size === 1 ? `Send to ${[...picked][0].name}` : `Send to ${picked.size} people`; };
  const items = ns.map(n => {
    const b = el('button', 'lrow many-pick'); b.type = 'button';
    const a = el('span', 'avatar near'); a.textContent = n.name.trim().charAt(0).toUpperCase() || '?';
    const t = el('span', 'row-text'); t.append(el('b', '', n.name), el('small', '', 'Nearby, on your network'));
    const tick = el('span', 'many-tick'); tick.append(icon('check'));
    b.append(a, t, tick);
    b.addEventListener('click', () => { tap(); if (picked.has(n)) picked.delete(n); else picked.add(n); b.classList.toggle('on', picked.has(n)); label(); });
    return b;
  });
  go.addEventListener('click', () => { if (!picked.size) return; tap(); ctx.close(); manyChoose([...picked], ctx.files, false); });
  ctx.page('Pick people nearby', 'Each one gets their own encrypted copy and accepts after checking the safety code.', [...items, go], true);
}
// Share the scan (many: openScanShare): an "Everyone" tile in front of the nearby people
var manyScanAll = false;
function manyScanTiles(near) {
  manyScanAll = false;
  const box = $('ssNear'); if (!box || near.length < 2) return;
  const tiles = [...box.children];
  const b = el('button', 'ss-p many-all'); b.type = 'button';
  const a = el('span', 'avatar grp'); a.append(icon('group'));
  const tick = el('span', 'ss-tick'); tick.append(icon('check'));
  b.append(a, tick, el('span', '', `Everyone (${near.length})`));
  b.title = 'Everyone with Drop open on your Wi-Fi. Each person accepts after checking the safety code.';
  b.addEventListener('click', () => {
    tap(); manyScanAll = !manyScanAll; b.classList.toggle('on', manyScanAll);
    near.forEach((n, i) => { const f = nearFriend(n); if (manyScanAll) ssPicked.add(f); else ssPicked.delete(f); tiles[i] && tiles[i].classList.toggle('on', manyScanAll); });
    ssSendLabel();
  });
  for (const t of tiles) t.addEventListener('click', () => { if (manyScanAll && !t.classList.contains('on')) { manyScanAll = false; b.classList.remove('on'); } });
  box.prepend(b);
}
// Send the scan (many: ssSend): the nearby people go as one paced batch, friends as before
function manySplitSend(who, files) {
  const near = who.filter(f => f.near && f.temp), rest = who.filter(f => !(f.near && f.temp));
  for (const p of rest) startSend(p, files);
  if (near.length > 1 || manyScanAll) sendToMany(manyScanAll ? nearList() : near, files, manyScanAll);
  else for (const p of near) startSend(p, files);
  manyScanAll = false;
}

// Receiving (many: card, onOffer): decline everything from one nearby sender, and turn away the
// rest of their offers until Drop is reopened
function manyDeclineAllBtn(x, btn) {
  const f = friends[x.fid];
  if (!f || !f.near || !f.temp) return;
  const b = btn(`Decline all from ${nameOf(f)}`, 'quiet', () => manyDeclineAll(f.id));
  b.title = `Declines everything ${nameOf(f)} is offering, and turns away their offers until you reopen Drop.`;
}
function manyDeclineAll(fid) {
  manyMuted.add(fid);
  let n = 0;
  for (const x of [...xfers.values()]) if (x.dir === 'in' && x.fid === fid && x.state === 'asked') { decline(x); n++; }
  toast(`Declined ${n === 1 ? 'it' : n + ' offers'} from ${nameOf(friends[fid])}. Their offers are turned away until you reopen Drop. You can also turn off Nearby in Settings.`);
}
function manyMutedOffer(f, m) {
  if (!f.near || !manyMuted.has(f.id)) return false;
  signal(f, { t: 'decline', xid: m.xid }, !!f.temp);
  return true;
}
// ================================================================ end of SEND TO EVERYONE NEARBY

// ---------------------------------------------------------------- mark up a photo before sending
// Crop (drag a box), turn, draw (pick a colour), blur (drag over a part: it's pixelated). Undo
// steps back. The edited photo is sent as a JPEG; untouched, the original goes as it was.
let ed = null; // { file, cv (current), hist: [], tool, color, view, changed }
$('pickEditBtn').addEventListener('click', () => { if (sendSheet.open) sendSheet.close(); $('pickEdit').value = ''; $('pickEdit').click(); });
$('pickEdit').addEventListener('change', async e => {
  const file = e.target.files && e.target.files[0]; if (!file) return;
  let bmp;
  try { bmp = await createImageBitmap(file, { imageOrientation: 'from-image' }); }
  catch (err) { try { bmp = await createImageBitmap(file); } catch (er2) { toast("This browser can't open that photo for editing (HEIC on some phones). Send it as it is."); return; } }
  const k = Math.min(1, 4096 / Math.max(bmp.width, bmp.height));
  const cv = document.createElement('canvas'); cv.width = Math.round(bmp.width * k); cv.height = Math.round(bmp.height * k);
  cv.getContext('2d').drawImage(bmp, 0, 0, cv.width, cv.height);
  ed = { file, cv, hist: [], tool: null, color: '#ff3b30', view: null, changed: false, target: pickFor };
  edTool(null);
  const d = $('editor'); if (d.showModal) d.showModal(); else d.setAttribute('open', '');
  requestAnimationFrame(edDraw);
});
const edCopy = cv => { const c = document.createElement('canvas'); c.width = cv.width; c.height = cv.height; c.getContext('2d').drawImage(cv, 0, 0); return c; };
function edPush() { ed.hist.push(edCopy(ed.cv)); if (ed.hist.length > 12) ed.hist.shift(); ed.changed = true; }
function edTool(t) {
  if (!ed) return;
  ed.tool = t;
  document.querySelectorAll('#edTools button').forEach(b => b.classList.toggle('on', b.dataset.tool === t));
  $('edColors').hidden = t !== 'draw';
  $('edSel').hidden = true;
  $('edSub').textContent = t === 'crop' ? 'Drag a box around what to keep' : t === 'draw' ? 'Draw with a finger' : t === 'blur' ? 'Drag over what to hide' : 'Pick a tool below';
}
function edDraw() {
  if (!ed) return;
  const st = $('edStage'), c = $('edCanvas'), r = st.getBoundingClientRect(), dpr = devicePixelRatio || 1;
  c.width = Math.round(r.width * dpr); c.height = Math.round(r.height * dpr);
  const s = Math.min(r.width / ed.cv.width, r.height / ed.cv.height), ox = (r.width - ed.cv.width * s) / 2, oy = (r.height - ed.cv.height * s) / 2;
  ed.view = { s, ox, oy, r };
  const g = c.getContext('2d'); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, r.width, r.height);
  g.drawImage(ed.cv, ox, oy, ed.cv.width * s, ed.cv.height * s);
}
window.addEventListener('resize', () => { if ($('editor').open) edDraw(); });
// Mirror left to right. Front cameras show a mirrored preview but save the true image, so a
// selfie can look "reversed": Flip turns it into what you saw.
function edFlip(cv) {
  const r = document.createElement('canvas'); r.width = cv.width; r.height = cv.height;
  const g = r.getContext('2d'); g.translate(r.width, 0); g.scale(-1, 1); g.drawImage(cv, 0, 0);
  return r;
}
document.querySelectorAll('#edTools button').forEach(b => b.addEventListener('click', () => {
  if (!ed) return;
  if (b.dataset.tool === 'rotate') { edPush(); ed.cv = s2Rot90(ed.cv); edDraw(); return; }
  if (b.dataset.tool === 'flip') { edPush(); ed.cv = edFlip(ed.cv); edDraw(); return; } // a selfie back to how the preview showed it
  edTool(ed.tool === b.dataset.tool ? null : b.dataset.tool);
}));
document.querySelectorAll('#edColors button').forEach(b => { b.style.background = b.dataset.c; }); // set here: the page's CSP allows no inline styles
document.querySelectorAll('#edColors button').forEach(b => b.addEventListener('click', () => {
  if (!ed) return; ed.color = b.dataset.c; document.querySelectorAll('#edColors button').forEach(x => x.classList.toggle('on', x === b));
}));
$('edUndo').addEventListener('click', () => { if (ed && ed.hist.length) { ed.cv = ed.hist.pop(); ed.changed = ed.hist.length > 0; edDraw(); } });
(() => {
  const st = $('edStage'), sel = $('edSel');
  let start = null, last = null, rect = null;
  const toImg = e => { const v = ed.view; return { x: (e.clientX - v.r.left - v.ox) / v.s, y: (e.clientY - v.r.top - v.oy) / v.s }; };
  const clampP = p => ({ x: Math.max(0, Math.min(ed.cv.width, p.x)), y: Math.max(0, Math.min(ed.cv.height, p.y)) });
  st.addEventListener('pointerdown', e => {
    if (!ed || !ed.tool || !ed.view) return;
    e.preventDefault(); st.setPointerCapture(e.pointerId);
    start = clampP(toImg(e)); last = start; rect = null;
    if (ed.tool === 'draw') edPush();
  });
  st.addEventListener('pointermove', e => {
    if (!start || !ed) return;
    const p = clampP(toImg(e)), v = ed.view;
    if (ed.tool === 'draw') {
      const g = ed.cv.getContext('2d');
      g.strokeStyle = ed.color; g.lineCap = g.lineJoin = 'round'; g.lineWidth = Math.max(4, Math.min(ed.cv.width, ed.cv.height) / 120);
      g.beginPath(); g.moveTo(last.x, last.y); g.lineTo(p.x, p.y); g.stroke();
      last = p; edDraw(); return;
    }
    const x = Math.min(start.x, p.x), y = Math.min(start.y, p.y), w = Math.abs(p.x - start.x), h = Math.abs(p.y - start.y);
    rect = w > 8 && h > 8 ? { x, y, w, h } : null;
    sel.className = 'ed-sel' + (ed.tool === 'blur' ? ' blur' : '');
    Object.assign(sel.style, { left: (v.ox + x * v.s) + 'px', top: (v.oy + y * v.s) + 'px', width: (w * v.s) + 'px', height: (h * v.s) + 'px' });
    sel.hidden = !rect;
  });
  const end = () => {
    if (!start || !ed) return;
    start = null; sel.hidden = true;
    if (!rect) return;
    const { x, y, w, h } = { x: Math.round(rect.x), y: Math.round(rect.y), w: Math.round(rect.w), h: Math.round(rect.h) };
    edPush();
    if (ed.tool === 'crop') {
      const c = document.createElement('canvas'); c.width = w; c.height = h; c.getContext('2d').drawImage(ed.cv, x, y, w, h, 0, 0, w, h);
      ed.cv = c; edTool(null);
    } else if (ed.tool === 'blur') { // pixelate: shrink the part a lot, then stretch it back without smoothing
      const blk = Math.max(8, Math.round(Math.min(ed.cv.width, ed.cv.height) / 45));
      const sw = Math.max(1, Math.round(w / blk)), sh = Math.max(1, Math.round(h / blk));
      const t = document.createElement('canvas'); t.width = sw; t.height = sh; t.getContext('2d').drawImage(ed.cv, x, y, w, h, 0, 0, sw, sh);
      const g = ed.cv.getContext('2d'); g.imageSmoothingEnabled = false; g.drawImage(t, 0, 0, sw, sh, x, y, w, h); g.imageSmoothingEnabled = true;
    }
    rect = null; edDraw();
  };
  st.addEventListener('pointerup', end); st.addEventListener('pointercancel', end);
})();
$('edClose').addEventListener('click', () => { if (ed && ed.changed && !confirm('Throw away your changes?')) return; $('editor').close(); });
$('editor').addEventListener('close', () => { ed = null; });
$('edSend').addEventListener('click', async () => {
  if (!ed) return;
  const target = ed.target;
  let file = ed.file;
  if (ed.changed) {
    const blob = await new Promise(r => ed.cv.toBlob(r, 'image/jpeg', 0.92));
    file = new File([blob], ed.file.name.replace(/\.[^.]+$/, '') + ' (edited).jpg', { type: 'image/jpeg' });
  }
  $('editor').close();
  deliver([file], target);
});

// ---------------------------------------------------------------- scanner: pages into one PDF
// Photograph a page: its corners are found (the biggest bright shape), you can drag them, and it's
// straightened. Add more pages, pick a look (Colour, Clean: shadows and uneven light evened out,
// Black and white), then save the PDF or send it. Everything happens on this phone.
let s2 = null; // { to, pages: [{ base: canvas, rot }], cur: { work, w, h, pts, view }, look, sel }
const s2dlg = $('scanner2');
function openDocScanner(to) {
  $('s2Lock').checked = false; $('s2Pass').value = ''; $('s2Pass').hidden = true;
  s2 = { to, pages: [], cur: null, look: pref('scanLook', 'clean'), sel: 0, redo: null, phoneCam: false };
  s2Mode('none');
  s2Shoot(); // straight to the camera: live in Drop, or the phone's own (camera section, below)
}
$('scanCam').addEventListener('change', async e => {
  const f = e.target.files && e.target.files[0];
  e.target.value = '';
  if (!f || !s2) { if (s2 && !s2.pages.length && !s2dlg.open) s2 = null; return; }
  s2.phoneCam = true; // the next pages the same way
  try { await s2Load(f); } catch (err) { toast("Couldn't open that photo."); }
});
async function s2Load(file) {
  const S = s2, cur = await s2Decode(file);
  if (s2 !== S) return; // closed meanwhile
  s2.cur = cur;
  if (!s2dlg.open) { if (s2dlg.showModal) s2dlg.showModal(); else s2dlg.setAttribute('open', ''); }
  s2Mode('adjust');
}
// A photo as a canvas to work on, with the page's corners found
async function s2Decode(file) {
  let bmp;
  try { bmp = await createImageBitmap(file, { imageOrientation: 'from-image' }); } catch (e) { bmp = await createImageBitmap(file); }
  const k = Math.min(1, 2600 / Math.max(bmp.width, bmp.height));
  const w = Math.round(bmp.width * k), h = Math.round(bmp.height * k);
  const work = document.createElement('canvas'); work.width = w; work.height = h;
  work.getContext('2d').drawImage(bmp, 0, 0, w, h);
  if (bmp.close) bmp.close();
  return { work, w, h, pts: s2Corners(work), rot: 0, view: null, src: file };
}
function s2Mode(m) {
  if (!s2) return;
  s2.mode = m;
  $('s2Live').hidden = m !== 'live'; $('s2LiveBtns').hidden = m !== 'live'; $('s2Phone').hidden = m !== 'live';
  if (m === 'live') s2LiveStart(); else { s2LiveStop(); $('s2Torch').hidden = true; }
  $('s2Adjust').hidden = m !== 'adjust'; $('s2AdjustBtns').hidden = m !== 'adjust';
  $('s2Review').hidden = m !== 'review'; $('s2ReviewBtns').hidden = m !== 'review'; $('s2Looks').hidden = m !== 'review';
  $('s2LockRow').hidden = m !== 'review';
  const n = s2.pages.length;
  $('scTitle').textContent = m !== 'review' ? `Page ${s2.redo != null ? s2.redo + 1 : n + 1}` : `Scan · ${n} ${n === 1 ? 'page' : 'pages'}`;
  $('s2Sub').textContent = m === 'live' ? 'Scan a document' : m === 'adjust' ? 'Drag the corners to the page\u2019s edges' : (s2.to === LINK ? 'Send makes a one-time link' : s2.to ? `Send goes to ${nameOf(s2.to)}` : 'Save it, or send it to someone');
  if (m === 'adjust') requestAnimationFrame(s2Draw);
  if (m === 'review') s2Review();
}
// Corners: where the page is (pageFind, camera section), or a frame a little inside the photo.
// .found says which.
function s2Corners(work) {
  const S = Math.min(1, 480 / Math.max(work.width, work.height)), W = Math.max(8, Math.round(work.width * S)), H = Math.max(8, Math.round(work.height * S));
  const c = document.createElement('canvas'); c.width = W; c.height = H;
  const g = c.getContext('2d', { willReadFrequently: true }); g.imageSmoothingQuality = 'high'; g.drawImage(work, 0, 0, W, H);
  const hit = pageFind(camGray(g.getImageData(0, 0, W, H).data, W * H), W, H);
  const mx = work.width * 0.08, my = work.height * 0.08;
  const pts = hit ? hit.pts.map(p => ({ x: (p.x + 0.5) / S, y: (p.y + 0.5) / S }))
    : [{ x: mx, y: my }, { x: work.width - mx, y: my }, { x: work.width - mx, y: work.height - my }, { x: mx, y: work.height - my }];
  pts.found = !!hit;
  return pts;
}
function s2Draw() {
  const c = s2 && s2.cur; if (!c || s2.mode !== 'adjust') return;
  const stage = $('s2Adjust'), cv = $('s2Canvas'), r = stage.getBoundingClientRect(), dpr = devicePixelRatio || 1;
  cv.width = Math.round(r.width * dpr); cv.height = Math.round(r.height * dpr);
  const s = Math.min(r.width / c.w, r.height / c.h), ox = (r.width - c.w * s) / 2, oy = (r.height - c.h * s) / 2;
  c.view = { s, ox, oy };
  const g = cv.getContext('2d'); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, r.width, r.height);
  g.drawImage(c.work, ox, oy, c.w * s, c.h * s);
  const P = c.pts.map(p => [ox + p.x * s, oy + p.y * s]);
  g.fillStyle = 'rgba(0,0,0,.45)'; g.beginPath(); g.rect(0, 0, r.width, r.height);
  g.moveTo(...P[0]); for (const p of [P[3], P[2], P[1]]) g.lineTo(...p); g.closePath(); g.fill('evenodd');
  g.strokeStyle = '#A472FF'; g.lineWidth = 3; g.beginPath(); g.moveTo(...P[0]); for (const p of P.slice(1)) g.lineTo(...p); g.closePath(); g.stroke();
  document.querySelectorAll('.s2-h').forEach((h, i) => { h.style.left = P[i][0] + 'px'; h.style.top = P[i][1] + 'px'; });
}
window.addEventListener('resize', () => { if (s2dlg.open) s2Draw(); });
document.querySelectorAll('.s2-h').forEach(h => {
  const i = +h.dataset.i;
  h.addEventListener('pointerdown', e => { e.preventDefault(); h.setPointerCapture(e.pointerId); h.dragging = true; });
  h.addEventListener('pointermove', e => {
    const c = s2 && s2.cur; if (!h.dragging || !c || !c.view) return;
    const r = $('s2Adjust').getBoundingClientRect(), v = c.view;
    c.pts[i] = { x: Math.max(0, Math.min(c.w, (e.clientX - r.left - v.ox) / v.s)), y: Math.max(0, Math.min(c.h, (e.clientY - r.top - v.oy) / v.s)) };
    s2Draw();
  });
  const up = () => { h.dragging = false; };
  h.addEventListener('pointerup', up); h.addEventListener('pointercancel', up);
});
// Straighten: the homography from the output rectangle onto the four corners, sampled bilinearly
function s2Homography(src, W, H) {
  const dst = [[0, 0], [W, 0], [W, H], [0, H]], A = [], b = [];
  for (let k = 0; k < 4; k++) { const [x, y] = dst[k], { x: u, y: v } = src[k];
    A.push([x, y, 1, 0, 0, 0, -u * x, -u * y]); b.push(u); A.push([0, 0, 0, x, y, 1, -v * x, -v * y]); b.push(v); }
  for (let c = 0; c < 8; c++) {
    let p = c; for (let r = c + 1; r < 8; r++) if (Math.abs(A[r][c]) > Math.abs(A[p][c])) p = r;
    [A[c], A[p]] = [A[p], A[c]]; [b[c], b[p]] = [b[p], b[c]];
    for (let r = 0; r < 8; r++) { if (r === c) continue; const f = A[r][c] / A[c][c]; for (let k = c; k < 8; k++) A[r][k] -= f * A[c][k]; b[r] -= f * b[c]; } }
  return b.map((v, i) => v / A[i][i]);
}
// The four corners in reading order, worked out from where they are, not the order they were
// dragged in: crossing two handles (or a page found at an angle) would otherwise flip the page
// into a mirror image. Clockwise around the middle, starting at the top-left one.
function s2Order(pts) {
  const cx = pts.reduce((a, p) => a + p.x, 0) / 4, cy = pts.reduce((a, p) => a + p.y, 0) / 4;
  const cw = [...pts].sort((a, b) => Math.atan2(a.y - cy, a.x - cx) - Math.atan2(b.y - cy, b.x - cx)); // clockwise on screen (y down)
  const s = cw.reduce((k, p, i) => (p.x + p.y < cw[k].x + cw[k].y ? i : k), 0);
  return [0, 1, 2, 3].map(i => cw[(s + i) % 4]);
}
function s2Straighten(c) {
  const pts = s2Order(c.pts);
  const [tl, tr, br, bl] = pts, d = (a, e) => Math.hypot(a.x - e.x, a.y - e.y);
  let W = Math.max(d(tl, tr), d(bl, br)), H = Math.max(d(tl, bl), d(tr, br));
  const k = Math.min(1, 2200 / Math.max(W, H)); W = Math.max(16, Math.round(W * k)); H = Math.max(16, Math.round(H * k));
  const h = s2Homography(pts, W, H);
  const src = c.work.getContext('2d', { willReadFrequently: true }).getImageData(0, 0, c.w, c.h).data, sw = c.w, sh = c.h;
  const out = new ImageData(W, H), o = out.data;
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const z = h[6] * x + h[7] * y + 1, u = (h[0] * x + h[1] * y + h[2]) / z, v = (h[3] * x + h[4] * y + h[5]) / z;
    const x0 = Math.max(0, Math.min(sw - 2, Math.floor(u))), y0 = Math.max(0, Math.min(sh - 2, Math.floor(v)));
    const fx = Math.min(1, Math.max(0, u - x0)), fy = Math.min(1, Math.max(0, v - y0));
    const i00 = (y0 * sw + x0) * 4, i10 = i00 + 4, i01 = i00 + sw * 4, i11 = i01 + 4, j = (y * W + x) * 4;
    for (let ch = 0; ch < 3; ch++) o[j + ch] = (src[i00 + ch] * (1 - fx) + src[i10 + ch] * fx) * (1 - fy) + (src[i01 + ch] * (1 - fx) + src[i11 + ch] * fx) * fy;
    o[j + 3] = 255;
  }
  let cv = document.createElement('canvas'); cv.width = W; cv.height = H; cv.getContext('2d').putImageData(out, 0, 0);
  for (let r = 0; r < (c.rot || 0); r++) cv = s2Rot90(cv);
  return cv;
}
function s2Rot90(cv) {
  const r = document.createElement('canvas'); r.width = cv.height; r.height = cv.width;
  const g = r.getContext('2d'); g.translate(r.width, 0); g.rotate(Math.PI / 2); g.drawImage(cv, 0, 0);
  return r;
}
// The looks. Clean divides by a blurred copy of the page first, so shadows and uneven light go flat.
function s2Look(base, look) {
  const W = base.width, H = base.height;
  const c = document.createElement('canvas'); c.width = W; c.height = H;
  const g = c.getContext('2d', { willReadFrequently: true }); g.drawImage(base, 0, 0);
  const img = g.getImageData(0, 0, W, H), o = img.data, n = W * H;
  if (look === 'clean' || look === 'bw') {
    const bw = Math.max(8, Math.round(W / 24)), bh = Math.max(8, Math.round(H / 24));
    const sm = document.createElement('canvas'); sm.width = bw; sm.height = bh;
    const sg = sm.getContext('2d', { willReadFrequently: true }); sg.filter = 'blur(2px)'; sg.drawImage(base, 0, 0, bw, bh);
    const big = document.createElement('canvas'); big.width = W; big.height = H;
    const bg2 = big.getContext('2d', { willReadFrequently: true }); bg2.imageSmoothingQuality = 'high'; bg2.drawImage(sm, 0, 0, W, H);
    const bgd = bg2.getImageData(0, 0, W, H).data;
    for (let i = 0; i < n; i++) {
      const j = i * 4;
      if (look === 'bw') {
        const lum = (o[j] * 77 + o[j + 1] * 150 + o[j + 2] * 29) >> 8, bl = Math.max(24, (bgd[j] * 77 + bgd[j + 1] * 150 + bgd[j + 2] * 29) >> 8);
        let t = Math.min(1, lum / bl); t = (t - 0.55) / 0.35; t = t < 0 ? 0 : t > 1 ? 1 : t; t = t * t * (3 - 2 * t);
        o[j] = o[j + 1] = o[j + 2] = t * 255;
      } else for (let ch = 0; ch < 3; ch++) {
        let t = Math.min(1.08, o[j + ch] / Math.max(24, bgd[j + ch])); t = (t - 0.25) / 0.72; o[j + ch] = Math.max(0, Math.min(255, t * 255));
      }
    }
  } else { // Colour: a gentle per-channel levels
    const hs = [0, 1, 2].map(() => new Array(256).fill(0));
    for (let i = 0; i < n; i++) { const j = i * 4; hs[0][o[j]]++; hs[1][o[j + 1]]++; hs[2][o[j + 2]]++; }
    const pct = (h, p) => { let a = 0; for (let i = 0; i < 256; i++) { a += h[i]; if (a >= n * p) return i; } return 255; };
    const lv = hs.map(h => { const lo = pct(h, 0.01), hi = Math.max(lo + 40, pct(h, 0.97)); return [lo, 255 / (hi - lo)]; });
    for (let i = 0; i < n; i++) { const j = i * 4; for (let ch = 0; ch < 3; ch++) o[j + ch] = Math.max(0, Math.min(255, (o[j + ch] - lv[ch][0]) * lv[ch][1])); }
  }
  g.putImageData(img, 0, 0);
  return c;
}
const s2Url = cv => new Promise(res => cv.toBlob(b => res(URL.createObjectURL(b)), 'image/jpeg', 0.85));
let s2Urls = [];
async function s2Review() {
  s2Urls.forEach(u => URL.revokeObjectURL(u)); s2Urls = [];
  document.querySelectorAll('#s2Looks button').forEach(b => b.classList.toggle('on', b.dataset.look === s2.look));
  const box = $('s2Pages'); box.textContent = '';
  s2.sel = Math.min(s2.sel, s2.pages.length - 1);
  for (let i = 0; i < s2.pages.length; i++) {
    const p = s2.pages[i];
    const t = document.createElement('canvas'), k = 160 / Math.max(p.base.width, p.base.height);
    t.width = Math.round(p.base.width * k); t.height = Math.round(p.base.height * k); t.getContext('2d').drawImage(p.base, 0, 0, t.width, t.height);
    const url = await s2Url(s2Look(t, s2.look)); s2Urls.push(url);
    const b = el('button', 's2-pg' + (i === s2.sel ? ' on' : '')); b.type = 'button';
    const im = el('img'); im.src = url; im.alt = 'Page ' + (i + 1);
    const del = el('button', 's2-del', '\u00d7'); del.type = 'button'; del.setAttribute('aria-label', 'Remove page ' + (i + 1));
    del.addEventListener('click', e => { e.stopPropagation(); s2.pages.splice(i, 1); if (!s2.pages.length) { s2.cur = null; s2Shoot(); return; } s2Review(); });
    b.append(im, el('i', '', String(i + 1)), del);
    b.addEventListener('click', () => { s2.sel = i; s2Review(); });
    box.append(b);
  }
  const big = await s2Url(s2Look(s2.pages[s2.sel].base, s2.look)); s2Urls.push(big);
  $('s2Big').src = big;
}
document.querySelectorAll('#s2Looks button').forEach(b => b.addEventListener('click', () => { s2.look = b.dataset.look; setPref('scanLook', s2.look); s2Review(); }));
$('s2Keep').addEventListener('click', () => {
  if (!s2 || !s2.cur) return;
  $('s2Keep').disabled = true;
  setTimeout(() => { // let the button show it's working; straightening a 12 MP photo takes a moment
    try { s2Add(s2.cur); s2Mode('review'); }
    finally { $('s2Keep').disabled = false; }
  }, 30);
});
$('s2Rotate').addEventListener('click', () => {
  const c = s2 && s2.cur; if (!c) return;
  c.rot = ((c.rot || 0) + 1) % 4;
  toast(c.rot ? `The page will be turned ${c.rot * 90}\u00b0` : 'Not turned');
});
$('s2Retake').addEventListener('click', () => s2Shoot());
$('s2More').addEventListener('click', () => s2Shoot());
$('s2Close').addEventListener('click', () => {
  if (s2 && s2.mode !== 'review' && s2.pages.length) { s2.cur = null; s2.redo = null; s2Mode('review'); return; } // back from a new page to the pages
  if (s2 && s2.pages.length && !confirm('Throw away this scan?')) return;
  s2dlg.close();
});
s2dlg.addEventListener('close', () => { s2Urls.forEach(u => URL.revokeObjectURL(u)); s2Urls = []; s2 = null; });

// ================================================================ camera (live scanner, QR, Drop camera)
// [cam-pure:start] Plain functions with no DOM, so tools/test-camera.mjs can run them in Node.
// Gray from RGBA pixels (the same weights as the scanner's looks)
function camGray(px, n) {
  const g = new Uint8Array(n);
  for (let i = 0, j = 0; i < n; i++, j += 4) g[i] = (px[j] * 77 + px[j + 1] * 150 + px[j + 2] * 29) >> 8;
  return g;
}
// Find a page in a small gray picture (about 200 to 500 px across). Straight edges are found with a
// Hough transform (each edge pixel votes only near its own gradient direction, so it's cheap), then
// every set of four lines that makes a big convex four-sided shape is scored by how much of each side
// is a real edge with the same light-to-dark direction all round (paper on a table). The biggest
// bright shape (as the photo scanner always did) is scored the same way, in case no lines are clear.
// Returns { pts: [tl, tr, br, bl] as {x, y} in this picture's pixels, score 0..1 } or null.
function pageFind(gray, W, H) {
  const N = W * H;
  if (W < 16 || H < 16) return null;
  const sm = camSmooth(gray, W, H), e = camSobel(sm, W, H), lines = camLines(e, W, H);
  // How well a four-sided shape sits on real edges: along each side, the picture just inside and just
  // outside must differ, and the same way round on all four sides
  const at = (x, y) => { x = x < 0 ? 0 : x > W - 1 ? W - 1 : x; y = y < 0 ? 0 : y > H - 1 ? H - 1 : y; return sm[(y | 0) * W + (x | 0)]; };
  const off = Math.max(2, Math.round(Math.min(W, H) / 80)), T = 10;
  function support(P) {
    // centre, to know which side is inside
    const cx = (P[0].x + P[1].x + P[2].x + P[3].x) / 4, cy = (P[0].y + P[1].y + P[2].y + P[3].y) / 4;
    let pos = 0, neg = 0, minPos = 1, minNeg = 1;
    for (let k = 0; k < 4; k++) {
      const p = P[k], q = P[(k + 1) % 4], dx = q.x - p.x, dy = q.y - p.y, len = Math.hypot(dx, dy) || 1;
      let nx = -dy / len, ny = dx / len;
      if ((cx - p.x) * nx + (cy - p.y) * ny < 0) { nx = -nx; ny = -ny; }
      const S = 24; let sp = 0, sn2 = 0;
      for (let s = 0; s < S; s++) {
        const f = 0.1 + 0.8 * (s + 0.5) / S, x = p.x + dx * f, y = p.y + dy * f;
        const d = at(x + nx * off, y + ny * off) - at(x - nx * off, y - ny * off);
        if (d > T) sp++; else if (d < -T) sn2++;
      }
      sp /= S; sn2 /= S; pos += sp; neg += sn2; minPos = Math.min(minPos, sp); minNeg = Math.min(minNeg, sn2);
    }
    // the weakest side counts double: three good sides and a made-up fourth isn't a page
    return Math.max((pos / 4 + minPos) / 2, (neg / 4 + minNeg) / 2);
  }
  const area = P => { let s = 0; for (let k = 0; k < 4; k++) { const p = P[k], q = P[(k + 1) % 4]; s += p.x * q.y - q.x * p.y; } return Math.abs(s) / 2; };
  const convex = P => { let sg = 0; for (let k = 0; k < 4; k++) { const p = P[k], q = P[(k + 1) % 4], r = P[(k + 2) % 4];
    const z = (q.x - p.x) * (r.y - q.y) - (q.y - p.y) * (r.x - q.x); if (Math.abs(z) < 1e-6) return false; const s = Math.sign(z); if (!sg) sg = s; else if (s !== sg) return false; } return true; };
  const cross = (l, m) => { const d = l.c * m.s - l.s * m.c; if (Math.abs(d) < 1e-6) return null; return { x: (l.r * m.s - m.r * l.s) / d, y: (l.c * m.r - m.c * l.r) / d }; };
  const angDiff = (l, m) => { const d = Math.abs(l.th - m.th); return Math.min(d, Math.PI - d); };
  const inside = p => p.x > -W * 0.03 && p.x < W * 1.03 && p.y > -H * 0.03 && p.y < H * 1.03;
  let best = null;
  const consider = (P, bonus = 0) => {
    const ar = area(P) / N; if (ar < 0.1 || ar > 0.995 || !convex(P)) return;
    // no corner squeezed to a sliver (an angle under about 35 degrees)
    for (let k = 0; k < 4; k++) { const p = P[(k + 3) % 4], q = P[k], r = P[(k + 1) % 4];
      const ax = p.x - q.x, ay = p.y - q.y, bx = r.x - q.x, by = r.y - q.y;
      const cosA = (ax * bx + ay * by) / ((Math.hypot(ax, ay) * Math.hypot(bx, by)) || 1); if (cosA > 0.82) return; }
    const sup = support(P); if (sup < 0.45) return;
    const score = sup * (0.75 + 0.25 * Math.sqrt(ar)) + bonus;
    if (!best || score > best.score) best = { pts: P, score, sup };
  };
  const pairs = [];
  for (let i = 0; i < lines.length; i++) for (let j = i + 1; j < lines.length; j++) {
    const l = lines[i], m = lines[j]; if (angDiff(l, m) > 0.6) continue;
    // far enough apart, measured from the picture's centre
    const dl = W / 2 * l.c + H / 2 * l.s - l.r, fx = W / 2 - dl * l.c, fy = H / 2 - dl * l.s;
    if (Math.abs(fx * m.c + fy * m.s - m.r) < Math.min(W, H) * 0.2) continue;
    pairs.push([l, m]);
  }
  for (let i = 0; i < pairs.length; i++) for (let j = i + 1; j < pairs.length; j++) {
    const [a1, b1] = pairs[i], [c1, d1] = pairs[j];
    if (Math.min(angDiff(a1, c1), angDiff(a1, d1), angDiff(b1, c1), angDiff(b1, d1)) < 0.6) continue;
    const P = [cross(a1, c1), cross(c1, b1), cross(b1, d1), cross(d1, a1)];
    if (P.some(p => !p || !inside(p))) continue;
    consider(s2Order(P.map(p => ({ x: Math.max(0, Math.min(W - 1, p.x)), y: Math.max(0, Math.min(H - 1, p.y)) }))));
  }
  const blob = pageBlob(sm, W, H);
  if (blob) consider(blob, -0.04); // lines first when they're about as good
  if (!best || best.sup < 0.55) return null;
  return { pts: best.pts, score: Math.min(1, best.score) };
}
// Smooth (two 3x3 box passes, close to a Gaussian): paper texture and small text mostly go away
function camSmooth(gray, W, H) {
  const a = new Uint8Array(gray), b = new Uint8Array(W * H);
  for (let pass = 0; pass < 2; pass++) {
    for (let y = 0; y < H; y++) { const o = y * W; b[o] = a[o]; b[o + W - 1] = a[o + W - 1];
      for (let x = 1; x < W - 1; x++) b[o + x] = (a[o + x - 1] + a[o + x] + a[o + x + 1]) * 0.3334; }
    for (let x = 0; x < W; x++) { a[x] = b[x]; a[(H - 1) * W + x] = b[(H - 1) * W + x]; }
    for (let y = 1; y < H - 1; y++) { const o = y * W; for (let x = 0; x < W; x++) a[o + x] = (b[o + x - W] + b[o + x] + b[o + x + W]) * 0.3334; }
  }
  return a;
}
// Sobel: each pixel's edge strength and direction; the edge pixels are the strongest 12% or so
function camSobel(sm, W, H) {
  const N = W * H, mag = new Float32Array(N), gx = new Float32Array(N), gy = new Float32Array(N), hist = new Uint32Array(256);
  for (let y = 1; y < H - 1; y++) {
    let i = y * W + 1;
    for (let x = 1; x < W - 1; x++, i++) {
      const p = sm[i - W - 1], q = sm[i - W + 1], u = sm[i + W - 1], v = sm[i + W + 1];
      const dx = (q + 2 * sm[i + 1] + v) - (p + 2 * sm[i - 1] + u), dy = (u + 2 * sm[i + W] + v) - (p + 2 * sm[i - W] + q);
      const m = Math.sqrt(dx * dx + dy * dy);
      mag[i] = m; gx[i] = dx; gy[i] = dy; hist[m > 1020 ? 255 : (m / 4) | 0]++;
    }
  }
  let th = 0, acc = 0; const want = N * 0.88;
  for (let v = 0; v < 256; v++) { acc += hist[v]; if (acc >= want) { th = v * 4; break; } }
  th = Math.max(th, 28);
  let n = 0; for (let i = 0; i < N; i++) if (mag[i] >= th) n++;
  const idx = new Int32Array(n); n = 0; for (let i = 0; i < N; i++) if (mag[i] >= th) idx[n++] = i;
  return { idx, gx, gy };
}
// Straight lines through the edge pixels: a Hough transform (2-degree steps; each pixel votes only
// near its own direction, so it's cheap), its strongest peaks, each then fitted exactly to its pixels
function camLines(e, W, H) {
  const NT = 90, D = Math.ceil(Math.hypot(W, H)), NR = 2 * D + 1, acc = new Uint16Array(NT * NR), { idx, gx, gy } = e;
  const cs = new Float32Array(NT), sn = new Float32Array(NT), ang = new Float32Array(idx.length);
  for (let t = 0; t < NT; t++) { cs[t] = Math.cos(t * Math.PI / NT); sn[t] = Math.sin(t * Math.PI / NT); }
  for (let k = 0; k < idx.length; k++) {
    const i = idx[k], x = i % W, y = (i - x) / W;
    let phi = Math.atan2(gy[i], gx[i]); if (phi < 0) phi += Math.PI; if (phi >= Math.PI) phi -= Math.PI;
    ang[k] = phi;
    const tc = Math.round(phi / Math.PI * NT);
    for (let d = -3; d <= 3; d++) {
      const t = (tc + d + NT) % NT, ri = Math.round(x * cs[t] + y * sn[t]) + D, j = t * NR + ri;
      if (acc[j] < 65535) acc[j]++;
    }
  }
  const minV = Math.max(12, Math.round(Math.min(W, H) * 0.18)), peaks = [];
  for (let t = 0; t < NT; t++) for (let r = 3; r < NR - 3; r++) {
    const v = acc[t * NR + r]; if (v < minV) continue;
    let isMax = true;
    for (let dt = -2; dt <= 2 && isMax; dt++) {
      let tt = t + dt, flip = false; if (tt < 0) { tt += NT; flip = true; } else if (tt >= NT) { tt -= NT; flip = true; }
      for (let dr = -3; dr <= 3; dr++) {
        if (!dt && !dr) continue;
        const rr = flip ? 2 * D - (r + dr) : r + dr, u = acc[tt * NR + rr];
        if (u > v || (u === v && tt * NR + rr < t * NR + r)) { isMax = false; break; }
      }
    }
    if (isMax) peaks.push({ t, r: r - D, v });
  }
  peaks.sort((p, q) => q.v - p.v);
  const lines = [];
  for (const p of peaks) {
    const th = p.t * Math.PI / NT;
    if (lines.some(m => { let d = Math.abs(m.th - th), rr = p.r; if (d > Math.PI / 2) { d = Math.PI - d; rr = -rr; } return d < 0.12 && Math.abs(m.r - rr) < 6; })) continue;
    lines.push({ th, r: p.r });
    if (lines.length >= 12) break;
  }
  return lines.map(l => camFit(l.th, l.r, idx, ang, W));
}
// Fit a line exactly (least squares, both ways) to the edge pixels near it that point its way
function camFit(th, r, idx, ang, W) {
  let c = Math.cos(th), s = Math.sin(th);
  for (let it = 0; it < 2; it++) {
    let n = 0, sx = 0, sy = 0, sxx = 0, syy = 0, sxy = 0;
    for (let k = 0; k < idx.length; k++) {
      let da = Math.abs(ang[k] - th); if (da > Math.PI / 2) da = Math.PI - da;
      if (da > 0.2) continue;
      const i = idx[k], x = i % W, y = (i - x) / W;
      if (Math.abs(x * c + y * s - r) > 2) continue;
      n++; sx += x; sy += y; sxx += x * x; syy += y * y; sxy += x * y;
    }
    if (n < 12) break;
    const mx = sx / n, my = sy / n, a = sxx / n - mx * mx, b = sxy / n - mx * my, d = syy / n - my * my;
    const lam = (a + d) / 2 - Math.sqrt(((a - d) / 2) ** 2 + b * b); // the smaller spread: across the line
    let nx = b, ny = lam - a; if (Math.abs(nx) + Math.abs(ny) < 1e-9) { nx = lam - d; ny = b; }
    const len = Math.hypot(nx, ny); if (!len) break;
    nx /= len; ny /= len;
    let t2 = Math.atan2(ny, nx); if (t2 < 0) { t2 += Math.PI; nx = -nx; ny = -ny; } if (t2 >= Math.PI) { t2 -= Math.PI; nx = -nx; ny = -ny; }
    th = t2; c = nx; s = ny; r = mx * c + my * s;
  }
  return { th, r, c, s };
}
// The biggest connected bright area (Otsu threshold) and its four extreme points
function pageBlob(gray, W, H) {
  const N = W * H, hist = new Array(256).fill(0);
  for (let i = 0; i < N; i++) hist[gray[i]]++;
  let sum = 0; for (let i = 0; i < 256; i++) sum += i * hist[i];
  let sB = 0, wB = 0, best = 0, th = 128;
  for (let i = 0; i < 256; i++) { wB += hist[i]; if (!wB) continue; const wF = N - wB; if (!wF) break; sB += i * hist[i];
    const v = wB * wF * (sB / wB - (sum - sB) / wF) ** 2; if (v > best) { best = v; th = i; } }
  const lab = new Int32Array(N).fill(-1), q = new Int32Array(N);
  let bestId = -1, bestN = 0, id = 0;
  for (let i = 0; i < N; i++) {
    if (lab[i] !== -1 || gray[i] <= th) continue;
    let head = 0, tail = 0, n = 0; q[tail++] = i; lab[i] = id;
    while (head < tail) { const p = q[head++]; n++; const x = p % W, y = (p - x) / W;
      if (x > 0 && lab[p - 1] === -1 && gray[p - 1] > th) { lab[p - 1] = id; q[tail++] = p - 1; }
      if (x < W - 1 && lab[p + 1] === -1 && gray[p + 1] > th) { lab[p + 1] = id; q[tail++] = p + 1; }
      if (y > 0 && lab[p - W] === -1 && gray[p - W] > th) { lab[p - W] = id; q[tail++] = p - W; }
      if (y < H - 1 && lab[p + W] === -1 && gray[p + W] > th) { lab[p + W] = id; q[tail++] = p + W; } }
    if (n > bestN) { bestN = n; bestId = id; } id++;
  }
  if (bestId < 0 || bestN < N * 0.1 || bestN > N * 0.97) return null;
  let tl = [1e9], tr = [-1e9], br = [-1e9], bl = [1e9];
  for (let i = 0; i < N; i++) { if (lab[i] !== bestId) continue; const x = i % W, y = (i - x) / W;
    if (x + y < tl[0]) tl = [x + y, x, y]; if (x - y > tr[0]) tr = [x - y, x, y];
    if (x + y > br[0]) br = [x + y, x, y]; if (x - y < bl[0]) bl = [x - y, x, y]; }
  return [tl, tr, br, bl].map(p => ({ x: p[1], y: p[2] }));
}
// Has the page stayed put? Corners (as fractions of the picture) all within tol of the last ones
function pageSame(a, b, tol = 0.02) {
  if (!a || !b) return false;
  for (let k = 0; k < 4; k++) if (Math.hypot(a[k].x - b[k].x, a[k].y - b[k].y) > tol) return false;
  return true;
}
// How much two small gray pictures differ (0..255 on average): a moving phone gives a big number
function camMotion(a, b) {
  if (!a || !b || a.length !== b.length) return 255;
  let s = 0; for (let i = 0; i < a.length; i += 3) s += Math.abs(a[i] - b[i]);
  return s / Math.ceil(a.length / 3);
}
// Soften a picture (gray, three 3x3 averages: a blur of about 1.4 px). Drop's codes are drawn as round
// dots, which jsQR often misses when they're sharp and nearly always reads once they run together.
function camSoften(px, w, h) {
  let a = camGray(px, w * h), b = new Uint8Array(a);
  for (let pass = 0; pass < 3; pass++) {
    for (let y = 1; y < h - 1; y++) for (let x = 1, i = y * w + 1; x < w - 1; x++, i++)
      b[i] = (a[i - w - 1] + a[i - w] + a[i - w + 1] + a[i - 1] + a[i] + a[i + 1] + a[i + w - 1] + a[i + w] + a[i + w + 1]) / 9;
    [a, b] = [b, a];
  }
  const o = new Uint8ClampedArray(w * h * 4);
  for (let i = 0, j = 0; i < a.length; i++, j += 4) { o[j] = o[j + 1] = o[j + 2] = a[i]; o[j + 3] = 255; }
  return o;
}
// Read a QR code in a still picture (RGBA pixels) with jsQR: the whole picture at a couple of sizes,
// then the middle, since a screenshot's code is usually small and in the middle. null if none.
function qrFromPixels(jsQR, px, W, H) {
  const shrink = (k, x0, y0, w0, h0) => { // box-average a region down by k (1 = a plain copy)
    const w = Math.max(1, Math.floor(w0 / k)), h = Math.max(1, Math.floor(h0 / k)), o = new Uint8ClampedArray(w * h * 4);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      let r = 0, g = 0, b = 0, n = 0;
      const ya = y0 + Math.floor(y * k), yb = Math.min(y0 + h0, y0 + Math.floor((y + 1) * k)) || ya + 1;
      const xa = x0 + Math.floor(x * k), xb = Math.min(x0 + w0, x0 + Math.floor((x + 1) * k)) || xa + 1;
      for (let yy = ya; yy < Math.max(yb, ya + 1); yy++) for (let xx = xa; xx < Math.max(xb, xa + 1); xx++) { const j = (yy * W + xx) * 4; r += px[j]; g += px[j + 1]; b += px[j + 2]; n++; }
      const j = (y * w + x) * 4; o[j] = r / n; o[j + 1] = g / n; o[j + 2] = b / n; o[j + 3] = 255;
    }
    return { o, w, h };
  };
  // A few sizes, softened and plain
  const L = Math.max(W, H), m = Math.round(Math.min(W, H) * 0.7), tries = [], seen = new Set();
  const add = (side, x, y, w, h) => { const k = Math.max(1, Math.max(w, h) / side), key = w + '/' + k; if (!seen.has(key)) { seen.add(key); tries.push([k, x, y, w, h]); } };
  add(640, 0, 0, W, H);
  if (L > 700) add(700, (W - m) >> 1, (H - m) >> 1, m, m); // the middle square
  add(800, 0, 0, W, H); for (const s of [420, 520, 360, 1400]) add(s, 0, 0, W, H);
  for (const [k, x0, y0, w0, h0] of tries) {
    const { o, w, h } = shrink(k, x0, y0, w0, h0);
    for (const soft of [true, false]) {
      try { const r = jsQR(soft ? camSoften(o, w, h) : o, w, h, { inversionAttempts: 'attemptBoth' }); if (r && r.data) return r.data; } catch (e) {}
    }
  }
  return null;
}
// [cam-pure:end]

// ---- Shared by the three camera views: open, stop, torch, zoom, tap to focus, take a still
const camOk = () => !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia);
const camStop = stream => { if (stream) stream.getTracks().forEach(t => t.stop()); };
async function camOpen({ facing = 'environment', w = 1920, h = 1080, audio = false } = {}) {
  const video = { facingMode: { ideal: facing }, width: { ideal: w }, height: { ideal: h } };
  try { return await navigator.mediaDevices.getUserMedia({ video, audio }); }
  catch (e) {
    if (e.name === 'NotAllowedError' || e.name === 'NotFoundError') throw e;
    return navigator.mediaDevices.getUserMedia({ video: true, audio }); // a camera that dislikes the sizes asked for
  }
}
// Why the camera didn't open, in plain words
function camWhy(e) {
  const n = e && e.name;
  if (n === 'NotAllowedError' || n === 'SecurityError') return 'Camera access is off. Allow the camera for this site in your browser\u2019s settings, then try again.';
  if (n === 'NotFoundError') return 'No camera found on this device.';
  if (n === 'NotReadableError' || n === 'AbortError') return 'Another app is using the camera. Close it, then try again.';
  return 'The camera didn\u2019t start. Try again.';
}
// Torch, zoom (buttons and pinch) and tap to focus, for one view. Each control only shows where the
// phone's camera offers it. use(stream) after opening, use(null) after stopping.
function camControls({ stage, torch, zoom }) {
  let track = null, caps = {}, on = false, z = 1, sending = false, again = false;
  // Everything goes in one request each time: a new request replaces the last one, torch included
  async function apply(extra) {
    if (!track) return false;
    if (sending && !extra) { again = true; return true; } // pinching: only the newest zoom matters
    const t = track, want = { ...(caps.torch ? { torch: on } : {}), ...(caps.zoom ? { zoom: z } : {}), ...extra };
    sending = true;
    let ok = true;
    try { await t.applyConstraints({ advanced: [want] }); } catch (e) { ok = false; }
    sending = false;
    if (again) { again = false; apply(); }
    return ok;
  }
  const base = () => (caps.zoom.min <= 1 && caps.zoom.max >= 1 ? 1 : caps.zoom.min); // what "1x" is on this camera
  const marks = () => { if (zoom) zoom.querySelectorAll('button').forEach(b => b.classList.toggle('on', Math.abs(b.z - z) < 0.05 * z)); };
  const setZoom = v => { z = Math.max(caps.zoom.min, Math.min(caps.zoom.max, v)); marks(); apply(); };
  function show() {
    caps = {}; try { caps = (track && track.getCapabilities && track.getCapabilities()) || {}; } catch (e) {}
    if (caps.zoom && !(caps.zoom.max > caps.zoom.min)) caps.zoom = null;
    if (torch) { torch.hidden = !caps.torch; torch.classList.toggle('on', on); torch.setAttribute('aria-pressed', on); }
    if (!zoom) return;
    zoom.textContent = ''; zoom.hidden = !caps.zoom;
    if (!caps.zoom) return;
    const b1 = base(), steps = [1, 2, 3, 5].filter(k => k * b1 <= caps.zoom.max).slice(0, 4).map(k => k * b1);
    if (caps.zoom.min < b1 * 0.95) steps.unshift(caps.zoom.min);
    for (const v of steps) {
      const b = el('button', '', `${Math.round(v / b1 * 10) / 10}\u00d7`); b.type = 'button'; b.z = v;
      b.addEventListener('click', () => { tap(); setZoom(v); }); zoom.append(b);
    }
    marks();
  }
  if (torch) torch.addEventListener('click', async () => {
    on = !on; torch.classList.toggle('on', on); torch.setAttribute('aria-pressed', on);
    if (!(await apply({}))) { on = false; torch.classList.remove('on'); torch.setAttribute('aria-pressed', false); toast('Can\u2019t turn the light on right now.'); }
  });
  async function focusAt(e) {
    const v = stage.querySelector('video'), sup = navigator.mediaDevices.getSupportedConstraints ? navigator.mediaDevices.getSupportedConstraints() : {};
    const modes = caps.focusMode || [], mode = ['single-shot', 'continuous'].find(m => modes.includes(m));
    if (!track || !mode || !v.videoWidth) return;
    const p = camPoint(v, e.clientX, e.clientY);
    if (p.x < 0 || p.x > 1 || p.y < 0 || p.y > 1) return;
    const ring = el('i', 'cam-ring'), r = stage.getBoundingClientRect();
    ring.style.left = e.clientX - r.left + 'px'; ring.style.top = e.clientY - r.top + 'px';
    stage.append(ring); setTimeout(() => ring.remove(), 900);
    await apply({ focusMode: mode, ...(sup.pointsOfInterest ? { pointsOfInterest: [p] } : {}) });
  }
  const pts = new Map(); let pinch = null, down = null;
  stage.addEventListener('pointerdown', e => {
    if (e.target.closest('button')) return;
    pts.set(e.pointerId, e); down = pts.size === 1 ? { x: e.clientX, y: e.clientY, at: Date.now() } : null;
    if (pts.size === 2 && caps.zoom) { const [a, b] = [...pts.values()]; pinch = { d: Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY) || 1, z }; }
  });
  stage.addEventListener('pointermove', e => {
    if (!pts.has(e.pointerId)) return;
    pts.set(e.pointerId, e);
    if (pinch && pts.size === 2) { const [a, b] = [...pts.values()]; setZoom(pinch.z * Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY) / pinch.d); }
  });
  const up = e => {
    if (!pts.delete(e.pointerId)) return;
    if (pts.size < 2) pinch = null;
    if (e.type === 'pointerup' && down && Date.now() - down.at < 350 && Math.hypot(e.clientX - down.x, e.clientY - down.y) < 12) focusAt(e);
    down = null;
  };
  for (const n of ['pointerup', 'pointercancel', 'pointerleave']) stage.addEventListener(n, up);
  return {
    use(stream) {
      track = stream ? stream.getVideoTracks()[0] : null; on = false; z = 1; pts.clear(); pinch = null;
      show(); if (caps.zoom) { z = base(); marks(); }
      const t = track; if (t) setTimeout(() => { if (track === t && !on && (!caps.torch || !caps.zoom)) show(); }, 700); // some phones report these late
    },
    refresh: () => { if (on) apply(); }, // taking a still can switch the torch off
  };
}
// How a video sits in its box: { s: scale, ox, oy }, for object-fit contain or cover
function camFitBox(v) {
  const r = v.getBoundingClientRect(), cover = getComputedStyle(v).objectFit === 'cover';
  const s = Math[cover ? 'max' : 'min'](r.width / v.videoWidth, r.height / v.videoHeight);
  return { r, s, ox: (r.width - v.videoWidth * s) / 2, oy: (r.height - v.videoHeight * s) / 2 };
}
// A point on the screen as fractions of the video picture
function camPoint(v, x, y) {
  const b = camFitBox(v);
  return { x: (x - b.r.left - b.ox) / (v.videoWidth * b.s), y: (y - b.r.top - b.oy) / (v.videoHeight * b.s) };
}
// A still: the camera's own photo, or a video frame where there's none. mirror: save it the way a
// mirrored preview showed it (selfies).
// Phones give a web page little memory, and a full-size photo unpacked takes 50 to 200 MB: a few of
// those and the whole page is closed. So the camera's photo is never unpacked here. Its size, and
// whether it's empty, are read from the file, and mirroring is a note in the file (EXIF orientation).
const CAM_PX = 12.6e6;     // as big as we ask for: 12 megapixels, what phones' own cameras save by default
let camFails = 0;          // photos in a row this camera didn't manage: after two, video frames
const camOwn = () => 'ImageCapture' in window && camFails < 2 && !camLight();
async function camStill(stream, video, mirror = false) {
  const track = stream.getVideoTracks()[0], seen = camPicture(video); // is there anything to see at all?
  if (camOwn() && track && track.readyState === 'live') {
    try {
      const ic = new ImageCapture(track), px = video.videoWidth * video.videoHeight;
      let size = null;
      try {
        const c = await ic.getPhotoCapabilities(), w = c.imageWidth && c.imageWidth.max, h = c.imageHeight && c.imageHeight.max;
        if (w && h) { const k = Math.min(1, Math.sqrt(CAM_PX / (w * h))); size = { imageWidth: Math.round(w * k), imageHeight: Math.round(h * k) }; }
      } catch (e) {}
      if (!size || size.imageWidth * size.imageHeight >= px) {
        const blob = await Promise.race([ic.takePhoto(size || undefined).catch(() => ic.takePhoto()), sleep(6000).then(() => null)]);
        if (blob && blob.size && !(seen && await camEmpty(blob))) { const out = mirror ? await camMirrorTag(blob) : blob; camFails = 0; return out; }
      }
    } catch (e) { /* this camera can't: use the video frame */ }
    camFails++;
  }
  if (!video.videoWidth) throw new Error('no picture');
  const c = document.createElement('canvas');
  try {
    for (let n = 0; n < 3; n++) { // again if it came out empty: the next frame, then a smaller one
      if (n) await sleep(150);
      const k = n < 2 ? Math.min(1, Math.sqrt(CAM_PX / (video.videoWidth * video.videoHeight))) : Math.min(1, 1920 / Math.max(video.videoWidth, video.videoHeight));
      c.width = Math.round(video.videoWidth * k); c.height = Math.round(video.videoHeight * k);
      const g = c.getContext('2d');
      if (mirror) g.setTransform(-1, 0, 0, 1, c.width, 0);
      g.drawImage(video, 0, 0, c.width, c.height);
      if (seen && !camPicture(c)) continue;
      const blob = await new Promise(r => c.toBlob(r, 'image/jpeg', 0.95));
      if (blob && blob.size) return blob;
    }
  } finally { c.width = c.height = 0; } // iPhones are short of canvas memory: give it back now
  throw new Error('no picture');
}
// Does this video or canvas show anything, or is it one flat colour? (looked at very small)
function camPicture(src) {
  try {
    const c = document.createElement('canvas'); c.width = c.height = 32;
    const g = c.getContext('2d', { willReadFrequently: true }); g.drawImage(src, 0, 0, 32, 32);
    const d = g.getImageData(0, 0, 32, 32).data, lo = [255, 255, 255], hi = [0, 0, 0];
    for (let i = 0; i < d.length; i += 4) for (let j = 0; j < 3; j++) { lo[j] = Math.min(lo[j], d[i + j]); hi[j] = Math.max(hi[j], d[i + j]); }
    return Math.max(hi[0] - lo[0], hi[1] - lo[1], hi[2] - lo[2]) > 6;
  } catch (e) { return false; }
}
// What a JPEG says about itself, read from its start: { head, w, h, at }. at: where its "which way
// up" tag is (0: it has none), le: how that number is written.
async function camJpeg(blob) {
  const head = new Uint8Array(await blob.slice(0, 262144).arrayBuffer()), v = new DataView(head.buffer), o = { head, w: 0, h: 0, at: 0, le: false };
  if (head.length < 4 || v.getUint16(0) !== 0xFFD8) return null;
  for (let p = 2; p + 10 <= head.length && head[p] === 0xFF && head[p + 1] !== 0xDA; p += 2 + v.getUint16(p + 2)) {
    const m = head[p + 1];
    if (m >= 0xC0 && m <= 0xCF && ![0xC4, 0xC8, 0xCC].includes(m)) { o.h = v.getUint16(p + 5); o.w = v.getUint16(p + 7); break; }
    if (m !== 0xE1 || o.at || p + 18 > head.length || v.getUint32(p + 4) !== 0x45786966) continue; // "Exif"
    const t = p + 10, le = v.getUint16(t) === 0x4949, d = t + v.getUint32(t + 4, le);
    if (d + 2 > head.length) continue;
    for (let i = 0, n = v.getUint16(d, le); i < n && d + 14 + i * 12 <= head.length; i++) {
      if (v.getUint16(d + 2 + i * 12, le) === 0x0112) { o.at = d + 10 + i * 12; o.le = le; break; }
    }
  }
  return o;
}
// An empty picture packs down to about 0.006 bytes a pixel, whatever its quality; real photos have
// grain and take more, even at night
async function camEmpty(blob) {
  const j = await camJpeg(blob).catch(() => null);
  return !!(j && j.w && blob.size / (j.w * j.h) < 0.0075);
}
// Too big to show as well: more than we asked the camera for
const camHuge = async f => { const j = f.type.startsWith('image') && await camJpeg(f).catch(() => null); return !!(j && j.w * j.h > 1.3 * CAM_PX); };
const camReady = () => el('p', 'cam-note cam-big', 'Your photo is ready to send, at full size.');
// Mirror a photo left to right without touching the picture: photo apps and browsers follow the tag
async function camMirrorTag(blob) {
  const j = await camJpeg(blob);
  if (!j) throw new Error('not a JPEG');
  if (j.at) {
    const v = new DataView(j.head.buffer);
    v.setUint16(j.at, [2, 2, 1, 4, 3, 6, 5, 8, 7][v.getUint16(j.at, j.le)] || 2, j.le); // each way up, mirrored
    return new Blob([j.head, blob.slice(j.head.length)], { type: 'image/jpeg' });
  }
  const tag = new Uint8Array([0xFF, 0xE1, 0, 34, 0x45, 0x78, 0x69, 0x66, 0, 0, 0x4D, 0x4D, 0, 42, 0, 0, 0, 8, 0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0]);
  return new Blob([j.head.subarray(0, 2), tag, blob.slice(2)], { type: 'image/jpeg' });
}
// If the phone closed Drop while its camera was on, it was too much for this phone: for a month the
// camera then works the light way (smaller, from the video). Going away normally clears the note.
const camNote = on => { if (on) setPref('camOn', Date.now()); else if (pref('camOn', 0)) setPref('camOn', 0); };
if (pref('camOn', 0)) { setPref('camLight', Date.now()); setPref('camOn', 0); }
const camLight = () => Date.now() - pref('camLight', 0) < 30 * 864e5;
const camStamp = () => { const d = new Date(), z = v => String(v).padStart(2, '0'); return `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())} ${z(d.getHours())}.${z(d.getMinutes())}.${z(d.getSeconds())}`; };

// ---- Document scanner, live: the page's edges drawn as you aim, the photo taken by itself once the
// page holds still (or with the shutter), page after page. A page whose edges are clear is kept
// straight away (Corners in the review changes them); otherwise the usual corner step opens.
let live = null; // { stream, timer, busy, ... } while the camera is on
const liveCtl = camControls({ stage: $('s2Live'), torch: $('s2Torch'), zoom: $('s2Zoom') });
// Take the next page: live, or with the phone's own camera app where live can't work or wasn't wanted
function s2Shoot() {
  if (!s2) return;
  if (!camOk() || s2.phoneCam) { s2LiveStop(); $('scanCam').value = ''; $('scanCam').click(); return; }
  if (!s2dlg.open) { if (s2dlg.showModal) s2dlg.showModal(); else s2dlg.setAttribute('open', ''); }
  s2Mode('live');
}
function s2LiveStop() {
  if (!live) return;
  clearTimeout(live.timer); camStop(live.stream); live = null;
  liveCtl.use(null); $('s2Video').srcObject = null;
}
function s2LiveSay(text) { // instead of the picture: what's wrong and what to do
  $('s2LiveMsg').hidden = !text; $('s2LiveText').textContent = text || ''; $('s2Shutter').disabled = !!text;
}
async function s2LiveStart() {
  s2LiveStop();
  const me2 = live = { stream: null, timer: 0, busy: false, last: null, anchor: null, since: 0, armed: true, shown: null, taken: null, tookAt: 0, changes: 0 };
  s2LiveSay(''); s2LiveBar(); $('s2Hint').textContent = 'Starting the camera\u2026';
  let stream;
  // iPhone has no separate photo mode for web pages, so there the video itself must be as big as it gets
  const big = !('ImageCapture' in window) && !camLight();
  try { stream = await camOpen({ w: big ? 4096 : 1920, h: big ? 3072 : 1440 }); }
  catch (e) { if (live === me2) { live = null; s2LiveSay(camWhy(e)); $('s2Hint').textContent = ''; } return; }
  if (live !== me2) { camStop(stream); return; } // closed while the camera was starting
  me2.stream = stream;
  const v = $('s2Video'); v.srcObject = stream; try { await v.play(); } catch (e) {}
  if (live !== me2) return;
  liveCtl.use(stream);
  s2LiveTick(me2);
}
const s2Small = document.createElement('canvas');
function s2LiveTick(L) {
  if (live !== L) return;
  const v = $('s2Video'), t0 = performance.now();
  if (!L.busy && v.readyState >= 2 && v.videoWidth) {
    const k = 240 / Math.max(v.videoWidth, v.videoHeight), W = Math.round(v.videoWidth * k), H = Math.round(v.videoHeight * k);
    if (s2Small.width !== W || s2Small.height !== H) { s2Small.width = W; s2Small.height = H; }
    const g = s2Small.getContext('2d', { willReadFrequently: true }); g.drawImage(v, 0, 0, W, H);
    const gray = camGray(g.getImageData(0, 0, W, H).data, W * H), hit = pageFind(gray, W, H);
    const pts = hit && hit.pts.map(p => ({ x: (p.x + 0.5) / W, y: (p.y + 0.5) / H }));
    const moved = L.last ? camMotion(gray, L.last) : 0; L.last = gray;
    const whole = pts && pts.every(p => p.x > 0.01 && p.x < 0.99 && p.y > 0.01 && p.y < 0.99);
    // After a photo, wait for the page to be turned or moved before taking the next one
    // (for a few looks in a row: the light or focus settling after a photo isn't a new page)
    const now = performance.now();
    if (!L.armed && now - L.tookAt > 600) {
      L.changes = !pts || moved > 9 || (L.taken && !pageSame(pts, L.taken, 0.08)) ? L.changes + 1 : 0;
      if (L.changes > 2) L.armed = true;
    }
    if (!whole || hit.score < 0.7 || moved > 6 || !pageSame(pts, L.anchor, 0.025)) { L.anchor = whole ? pts : null; L.since = now; }
    const auto = pref('scanAuto', true), still = L.anchor ? now - L.since : 0;
    $('s2Hint').textContent = !L.armed ? 'Got it. Turn the page, or tap Done'
      : !pts ? 'Point at the page, with all four corners in view'
      : !whole ? 'Move back a little: all four corners in view'
      : auto ? (still > 250 ? 'Hold still\u2026' : 'Hold it steady') : 'Tap the button to take it';
    L.shown = pts && L.shown ? pts.map((p, i) => ({ x: (p.x + L.shown[i].x) / 2, y: (p.y + L.shown[i].y) / 2 })) : pts;
    s2LiveDraw(L.shown, L.armed && still > 250);
    if (auto && L.armed && still > 900) s2Snap(pts);
  }
  L.timer = setTimeout(() => s2LiveTick(L), Math.max(70, (performance.now() - t0) * 2)); // two thirds of the time free for the picture
}
function s2LiveDraw(pts, steady) {
  const v = $('s2Video'), cv = $('s2Over'), b = camFitBox(v), dpr = Math.min(2, devicePixelRatio || 1);
  const w = Math.round(b.r.width * dpr), h = Math.round(b.r.height * dpr);
  if (cv.width !== w || cv.height !== h) { cv.width = w; cv.height = h; }
  const g = cv.getContext('2d'); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, b.r.width, b.r.height);
  if (!pts) return;
  g.beginPath(); pts.forEach((p, i) => g[i ? 'lineTo' : 'moveTo'](b.ox + p.x * v.videoWidth * b.s, b.oy + p.y * v.videoHeight * b.s)); g.closePath();
  g.fillStyle = steady ? 'rgba(164,114,255,.32)' : 'rgba(164,114,255,.14)'; g.fill();
  g.strokeStyle = '#A472FF'; g.lineWidth = steady ? 5 : 3; g.lineJoin = 'round'; g.stroke();
}
async function s2Snap(seen) {
  const L = live, S = s2; if (!L || !L.stream || L.busy) return;
  L.busy = true; $('s2Shutter').disabled = true; tap();
  const f = $('s2Flash'); f.classList.remove('go'); void f.offsetWidth; f.classList.add('go');
  try {
    const blob = await camStill(L.stream, $('s2Video'));
    if (live !== L || s2 !== S) return;
    liveCtl.refresh();
    const cur = await s2Decode(blob);
    if (live !== L || s2 !== S) return;
    if (!cur.pts.found) { // no clear edges: set the corners by hand
      S.cur = cur; s2Mode('adjust'); return;
    }
    await sleep(20); // let the flash show before the straightening
    if (live !== L || s2 !== S) return;
    L.taken = seen || L.shown; L.armed = false; L.tookAt = performance.now(); L.changes = 0; L.anchor = null; L.last = null;
    if (s2Add(cur)) s2LiveBar(); else s2Mode('review'); // (a retaken page goes back to the review)
  } catch (e) { if (live === L) toast('Couldn\u2019t take that photo. Try again.'); }
  finally { L.busy = false; if (live === L) $('s2Shutter').disabled = false; }
}
// Keep a page: a new one at the end (true), or in place of the one being redone (false)
function s2Add(cur) {
  const page = { base: s2Straighten(cur), src: cur.src, pts: cur.pts, rot: cur.rot || 0 }, i = s2.redo;
  s2.redo = null; s2.cur = null;
  if (i != null && s2.pages[i]) { s2.pages[i] = page; s2.sel = i; return false; }
  s2.pages.push(page); s2.sel = s2.pages.length - 1;
  return true;
}
function s2LiveBar() {
  const n = s2 ? s2.pages.length : 0, auto = pref('scanAuto', true);
  $('s2Done').hidden = !n; $('s2DoneN').textContent = `Done \u00b7 ${n}`;
  $('s2Auto').textContent = auto ? 'Auto on' : 'Auto off'; $('s2Auto').classList.toggle('on', auto); $('s2Auto').setAttribute('aria-pressed', auto);
  $('scTitle').textContent = `Page ${s2 && s2.redo != null ? s2.redo + 1 : n + 1}`;
}
$('s2Shutter').addEventListener('click', () => s2Snap(null));
$('s2Auto').addEventListener('click', () => { tap(); setPref('scanAuto', !pref('scanAuto', true)); if (live) live.anchor = null; s2LiveBar(); });
$('s2Done').addEventListener('click', () => { if (s2 && s2.pages.length) { s2.redo = null; s2Mode('review'); } });
$('s2Again').addEventListener('click', () => { if (s2) { s2.phoneCam = false; s2LiveStart(); } });
for (const id of ['s2Phone', 's2Phone2']) $(id).addEventListener('click', () => {
  if (!s2) return;
  s2LiveStop(); s2LiveSay('Using the phone\u2019s own camera. Your photo comes back here.'); $('s2Hint').textContent = '';
  $('scanCam').value = ''; $('scanCam').click();
});
// Change a page's corners after the fact
$('s2Corners').addEventListener('click', async () => {
  const S = s2, i = S ? S.sel : -1, p = S && S.pages[i]; if (!p || !p.src) return;
  try { const cur = await s2Decode(p.src); if (s2 !== S || S.mode !== 'review') return; cur.pts = p.pts; cur.rot = p.rot; S.cur = cur; S.redo = i; s2Mode('adjust'); }
  catch (e) { toast('Couldn\u2019t open that page.'); }
});
s2dlg.addEventListener('close', s2LiveStop);

// ---- Drop's camera: a photo or a video, sent as soon as it's taken. For speed: the phone's own
// camera app does more to a photo (night mode, HDR), and says so in the hint.
const dcDlg = $('dropCam');
let dc = null; // { to, mode, facing, stream, rec, file, url, turn } while open
const dcCtl = camControls({ stage: $('dcStage'), torch: $('dcTorch'), zoom: $('dcZoom') });
function openDropCam(to = null) { // to: who gets it (as in the Send sheet), or null to ask afterwards
  dc = { to, mode: 'photo', facing: 'environment', stream: null, rec: null, file: null, url: null, turn: 0 };
  if (dcDlg.showModal) dcDlg.showModal(); else dcDlg.setAttribute('open', '');
  dcStart();
}
function dcSay(text) { $('dcMsg').hidden = !text; $('dcText').textContent = text || ''; }
function dcStop() { // the camera and microphone, fully off
  if (!dc) return;
  dc.turn++;
  if (dc.rec && dc.rec.state !== 'inactive') { try { dc.rec.stop(); } catch (e) {} } // what was recorded is kept (dcRecord's onstop)
  camStop(dc.stream); dc.stream = null;
  dcCtl.use(null); $('dcVideo').srcObject = null;
}
async function dcStart() {
  if (!dc) return;
  dcStop();
  const D = dc, turn = ++D.turn, video = D.mode === 'video', uhd = video && pref('cam4k', false);
  dcSay(''); dcBar();
  if (!camOk()) { dcSay('This browser can\u2019t use the camera here. Send a photo from your gallery instead.'); return; }
  const big = !video && !('ImageCapture' in window) && !camLight();
  const want = { facing: D.facing, w: video ? (uhd ? 3840 : 1920) : big ? 4096 : 1920, h: video ? (uhd ? 2160 : 1080) : big ? 3072 : 1440 };
  let stream, mute = false;
  try {
    try { stream = await camOpen({ ...want, audio: video }); }
    catch (e) { if (!video) throw e; stream = await camOpen(want); mute = true; } // no microphone: a video without sound
  } catch (e) { if (dc === D && D.turn === turn) dcSay(camWhy(e)); return; }
  if (dc !== D || D.turn !== turn) { camStop(stream); return; } // closed or switched meanwhile
  D.stream = stream; D.mute = mute; camNote(true);
  const s = stream.getVideoTracks()[0].getSettings ? stream.getVideoTracks()[0].getSettings() : {};
  const v = $('dcVideo'); v.classList.toggle('mirror', (s.facingMode || D.facing) === 'user'); // like a mirror while you aim, and photos are saved that way (dcPhoto)
  v.srcObject = stream; try { await v.play(); } catch (e) {}
  if (dc !== D || D.turn !== turn) return;
  dcCtl.use(stream); dcBar();
}
function dcBar() {
  if (!dc) return;
  const video = dc.mode === 'video', rec = !!dc.rec, done = !!dc.file;
  dcDlg.classList.toggle('is-video', video); dcDlg.classList.toggle('is-rec', rec);
  $('dcShootBar').hidden = done; $('dcDoneBar').hidden = !done;
  $('dcStage').hidden = done; $('dcPreview').hidden = !done;
  $('dcTools').hidden = done || rec;
  document.querySelectorAll('#dcModes button').forEach(b => { b.classList.toggle('on', b.dataset.mode === dc.mode); b.disabled = rec; });
  $('dcShutter').setAttribute('aria-label', rec ? 'Stop recording' : video ? 'Start recording' : 'Take a photo');
  $('dcShutter').disabled = !dc.stream || !!dc.busy;
  $('dcFlip').disabled = rec; $('dcPhone').hidden = rec || !(isIOS || isAndroid) || / DropApp\//.test(navigator.userAgent); // (the Drop app's own picker can't open the camera)
  $('dc4k').hidden = !video; $('dc4k').textContent = pref('cam4k', false) ? '4K' : 'HD';
  $('dcTitle').textContent = done ? (dc.file.type.startsWith('video') ? 'Your video' : 'Your photo') : 'Camera';
  $('dcSub').textContent = done ? `${dc.file.size ? fmtSize(dc.file.size) : ''}${dc.note ? ' \u00b7 ' + dc.note : ''}`
    : dc.to && dc.to !== LINK && friends[dc.to] ? `Goes to ${nameOf(friends[dc.to])}` : dc.to === LINK ? 'Goes in a one-time link' : 'Take it, then pick who gets it';
  $('dcHint').textContent = video && dc.stream && dc.mute ? 'No sound: allow the microphone for this site to record it.'
    : 'Made for speed. Your phone\u2019s own camera app usually takes better-looking photos.';
}
function dcTake(blob, name, note = '', shot = null) { // show what was taken (shot: a small picture of it, if it's too big to show)
  dcStop(); // the camera's memory first
  setTimeout(() => { if (dc && dc.file) camNote(false); }, 4000); // shown, and still here
  dc.file = new File([blob], name, { type: blob.type }); dc.url = URL.createObjectURL(dc.file); dc.note = note;
  const box = $('dcPreview'); box.textContent = '';
  if (shot) { box.append(shot); dcBar(); return; }
  const m = el(blob.type.startsWith('video') ? 'video' : 'img');
  if (m.tagName === 'VIDEO') { m.controls = true; m.playsInline = true; m.preload = 'metadata'; } else m.alt = 'The photo you took';
  m.src = dc.url + (m.tagName === 'VIDEO' ? '#t=0.05' : ''); box.append(m); // (a video shows its first picture, not black)
  dcBar();
}
function dcDrop() { if (dc && dc.url) URL.revokeObjectURL(dc.url); if (dc) { dc.file = dc.url = null; dc.note = ''; }
  for (const m of $('dcPreview').children) { if (m.tagName === 'CANVAS') m.width = m.height = 0; else m.removeAttribute('src'); } // give its memory back now
  $('dcPreview').textContent = ''; }
async function dcPhoto() {
  const D = dc, turn = D.turn; D.busy = true; dcBar(); tap();
  const f = $('dcFlash'); f.classList.remove('go'); void f.offsetWidth; f.classList.add('go');
  try {
    const v = $('dcVideo'), mirror = v.classList.contains('mirror');
    const blob = await camStill(D.stream, v, mirror); // a selfie comes out as you saw it
    let shot = null;
    if (await camHuge(blob) && v.videoWidth) { // show the video's picture of it instead
      const k = Math.min(1, 1280 / Math.max(v.videoWidth, v.videoHeight));
      shot = document.createElement('canvas'); shot.width = Math.round(v.videoWidth * k); shot.height = Math.round(v.videoHeight * k);
      const g = shot.getContext('2d'); if (mirror) g.setTransform(-1, 0, 0, 1, shot.width, 0); g.drawImage(v, 0, 0, shot.width, shot.height);
    }
    D.busy = false;
    if (dc !== D || D.turn !== turn) return;
    dcTake(blob, `Photo ${camStamp()}.${blob.type === 'image/png' ? 'png' : 'jpg'}`, '', shot);
  } catch (e) { if (dc === D) toast('Couldn\u2019t take that photo. Try again.'); }
  finally { D.busy = false; if (dc === D) dcBar(); }
}
// The best kind of video this browser can record: MP4 first, because every phone plays it
const DC_TYPES = ['video/mp4;codecs=avc1.640033,mp4a.40.2', 'video/mp4;codecs=avc1.640028,mp4a.40.2', 'video/mp4;codecs=avc1.42E01E,mp4a.40.2', 'video/mp4',
  'video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus', 'video/webm'];
function dcRecord() {
  if (!('MediaRecorder' in window)) { toast('This browser can\u2019t record video. Use your phone\u2019s camera app.'); return; }
  const D = dc, v = $('dcVideo'), px = v.videoWidth * v.videoHeight, bits = px > 3e6 ? 50e6 : px > 1e6 ? 20e6 : 8e6;
  const type = DC_TYPES.find(t => { try { return MediaRecorder.isTypeSupported(t); } catch (e) { return false; } });
  let rec;
  try { rec = new MediaRecorder(D.stream, { ...(type ? { mimeType: type } : {}), videoBitsPerSecond: bits, audioBitsPerSecond: 192e3 }); }
  catch (e) { try { rec = new MediaRecorder(D.stream); } catch (e2) { toast('This browser can\u2019t record video. Use your phone\u2019s camera app.'); return; } }
  const parts = [], note = D.mute ? 'no sound' : '';
  rec.ondataavailable = e => { if (e.data && e.data.size) parts.push(e.data); };
  rec.onstop = () => {
    clearInterval(D.clock); D.rec = null; $('dcTime').hidden = true;
    if (dc !== D) return; // closed: thrown away
    const mime = (rec.mimeType || type || 'video/mp4').split(';')[0], blob = new Blob(parts, { type: mime });
    if (!blob.size) { dcBar(); toast('Couldn\u2019t record that. Try again.'); if (!D.stream && !document.hidden) dcStart(); return; }
    dcTake(blob, `Video ${camStamp()}.${mime.includes('webm') ? 'webm' : 'mp4'}`, note);
  };
  try { rec.start(1000); } catch (e) { toast('Couldn\u2019t start recording. Try again.'); return; }
  D.rec = rec; tap();
  const t0 = Date.now(), show = () => { const s = Math.floor((Date.now() - t0) / 1000); $('dcTime').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; };
  $('dcTime').hidden = false; show(); D.clock = setInterval(show, 500);
  dcBar();
}
$('dcShutter').addEventListener('click', () => {
  if (!dc || !dc.stream || dc.busy) return;
  if (dc.rec) { if (dc.rec.state !== 'inactive') dc.rec.stop(); } else if (dc.mode === 'video') dcRecord(); else dcPhoto();
});
document.querySelectorAll('#dcModes button').forEach(b => b.addEventListener('click', () => { if (dc && !dc.rec && dc.mode !== b.dataset.mode) { tap(); dc.mode = b.dataset.mode; dcStart(); } }));
$('dcFlip').addEventListener('click', () => { if (dc && !dc.rec) { tap(); dc.facing = dc.facing === 'user' ? 'environment' : 'user'; dcStart(); } });
$('dc4k').addEventListener('click', () => { if (dc && !dc.rec) { tap(); setPref('cam4k', !pref('cam4k', false)); dcStart(); } });
$('dcAgain').addEventListener('click', dcStart);
// The phone's own camera app: the best photos, and it doesn't use this page's memory
$('dcPhone').addEventListener('click', () => { if (!dc || dc.rec) return; tap(); dcStop(); camNote(false); const i = $(dc.mode === 'video' ? 'dcPhoneVideo' : 'dcPhonePhoto'); i.setAttribute('capture', dc.facing === 'user' ? 'user' : 'environment'); i.value = ''; i.click(); });
for (const id of ['dcPhonePhoto', 'dcPhoneVideo']) {
  $(id).addEventListener('change', async e => {
    const f = e.target.files && e.target.files[0]; if (!f || !dc) return;
    const big = await camHuge(f); if (dc) dcTake(f, f.name || 'Photo.jpg', '', big ? camReady() : null);
  });
  $(id).addEventListener('cancel', () => { if (dc && dcDlg.open && !dc.file && !dc.stream) dcStart(); });
}
$('dcRetake').addEventListener('click', () => { dcDrop(); dcStart(); });
$('dcSave').addEventListener('click', async () => {
  const f = dc && dc.file; if (!f) return;
  if ((isIOS || isAndroid) && navigator.canShare && navigator.canShare({ files: [f] })) { try { await navigator.share({ files: [f] }); } catch (e) {} return; }
  await download(f); toast(`${f.name} saved to Downloads.`);
});
let dcBack = null; // what was taken, while the "Send to…" picker is up: closing the picker brings it back
$('dcSend').addEventListener('click', () => {
  if (!dc || !dc.file) return;
  const { file, to, note } = dc;
  dcDlg.close();
  if (to) { deliver([file], to); return; }
  dcBack = { file, note };
  chooseFriend([file], 'camera');
});
async function dcReturn() {
  const b = dcBack; dcBack = null; if (!b) return;
  const big = await camHuge(b.file); if (dc) return;
  dc = { to: null, mode: b.file.type.startsWith('video') ? 'video' : 'photo', facing: 'environment', stream: null, rec: null, file: null, url: null, turn: 0 };
  if (dcDlg.showModal) dcDlg.showModal(); else dcDlg.setAttribute('open', '');
  dcTake(b.file, b.file.name, b.note, big ? camReady() : null);
}
$('pickFriendClose').addEventListener('click', dcReturn);
$('pickFriendSheet').addEventListener('cancel', () => setTimeout(dcReturn));
$('pickFriendSheet').addEventListener('close', () => setTimeout(() => { dcBack = null; }, 50));
const dcLeave = () => !(dc && (dc.file || dc.rec)) || confirm('Throw this away?');
$('dcClose').addEventListener('click', () => { if (dcLeave()) dcDlg.close(); });
dcDlg.addEventListener('cancel', e => { if (!dcLeave()) e.preventDefault(); });
dcDlg.addEventListener('close', () => { const D = dc; if (!D) return; clearInterval(D.clock); dcStop(); camNote(false); dcDrop(); $('dcTime').hidden = true; dc = null; });
$('heroCam').addEventListener('click', () => { tap(); openDropCam(null); });
$('pickCamBtn').addEventListener('click', () => { const to = pickFor; if (sendSheet.open) sendSheet.close(); openDropCam(to); });

// Out of sight, every camera goes off; back again, the view you were in starts up where it was
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { s2LiveStop(); dcStop(); camNote(false); return; }
  if (s2 && s2dlg.open && s2.mode === 'live' && !live && $('s2LiveMsg').hidden) s2LiveStart();
  if (dc && dcDlg.open && !dc.file && !dc.rec && !dc.stream) dcStart();
});
window.addEventListener('pagehide', () => { s2LiveStop(); dcStop(); camNote(false); stopScanner(); });

// ---- Locking a PDF: the PDF standard's own AES-256 encryption (PDF 2.0, security handler V5/R6),
// which every current reader (Acrobat, Preview, Chrome, phones' viewers) asks a password for.
// A random file key encrypts every stream (AES-256-CBC); the password only unlocks that key.
const u8cat = (...a) => { const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let o = 0; for (const x of a) { out.set(x, o); o += x.length; } return out; };
async function aesCbc(key, iv, data, pad) { // pad=false: data is a whole number of blocks, no padding wanted
  const k = await crypto.subtle.importKey('raw', key, 'AES-CBC', false, ['encrypt']);
  const out = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, k, data));
  return pad ? out : out.slice(0, data.length); // WebCrypto always pads; without padding, the blocks before it are the answer
}
async function pdfHash(pw, salt, udata) { // ISO 32000-2, algorithm 2.B
  let k = new Uint8Array(await crypto.subtle.digest('SHA-256', u8cat(pw, salt, udata))), e = null, i = 0;
  while (i < 64 || e[e.length - 1] > i - 32) {
    const one = u8cat(pw, k, udata), k1 = new Uint8Array(one.length * 64);
    for (let j = 0; j < 64; j++) k1.set(one, j * one.length);
    e = await aesCbc(k.slice(0, 16), k.slice(16, 32), k1, false);
    let sum = 0; for (let j = 0; j < 16; j++) sum += e[j];
    k = new Uint8Array(await crypto.subtle.digest(['SHA-256', 'SHA-384', 'SHA-512'][sum % 3], e));
    i++;
  }
  return k.slice(0, 32);
}
async function pdfLock(password) {
  const pw = new TextEncoder().encode(password.normalize('NFKC')).slice(0, 127), rnd = n => crypto.getRandomValues(new Uint8Array(n));
  const fileKey = rnd(32), zero = new Uint8Array(16), none = new Uint8Array(0);
  const uvs = rnd(8), uks = rnd(8), ovs = rnd(8), oks = rnd(8);
  const U = u8cat(await pdfHash(pw, uvs, none), uvs, uks);
  const UE = await aesCbc(await pdfHash(pw, uks, none), zero, fileKey, false);
  const O = u8cat(await pdfHash(pw, ovs, U), ovs, oks);           // the owner password is the same one
  const OE = await aesCbc(await pdfHash(pw, oks, U), zero, fileKey, false);
  const P = -4;                                                     // everything allowed once it's open
  const perms = u8cat(new Uint8Array(new Int32Array([P]).buffer), new Uint8Array([255, 255, 255, 255]), new TextEncoder().encode('Tadb'), rnd(4));
  const Perms = await aesCbc(fileKey, zero, perms, false);
  return { fileKey, U, UE, O, OE, P, Perms, id: rnd(16) };
}
const pdfHex = b => '<' + [...b].map(x => x.toString(16).padStart(2, '0')).join('') + '>';
// A small PDF of JPEG pages (each page as wide as A4, as tall as the page is); locked if a lock is given
async function s2Pdf(pages, lock = null) {
  const enc8 = s => new TextEncoder().encode(s), parts = [], offs = [];
  let len = 0;
  const put = x => { const b = typeof x === 'string' ? enc8(x) : x; parts.push(b); len += b.length; };
  const obj = (n, body) => { offs[n] = len; put(`${n} 0 obj\n`); for (const b of [].concat(body)) put(b); put('\nendobj\n'); };
  put('%PDF-1.4\n%\u00e2\u00e3\u00cf\u00d3\n');
  const kids = pages.map((_, i) => `${3 + i * 3} 0 R`).join(' ');
  obj(1, '<< /Type /Catalog /Pages 2 0 R >>');
  obj(2, `<< /Type /Pages /Kids [${kids}] /Count ${pages.length} >>`);
  // each stream is encrypted on its own (a fresh random IV in front) when the PDF is locked
  const seal = async data => { if (!lock) return data; const iv = crypto.getRandomValues(new Uint8Array(16)); return u8cat(iv, await aesCbc(lock.fileKey, iv, data, true)); };
  for (let i = 0; i < pages.length; i++) {
    const p = pages[i], n = 3 + i * 3, W = 595.28, H = +(W * p.h / p.w).toFixed(2);
    const content = await seal(enc8(`q ${W} 0 0 ${H} 0 0 cm /Im0 Do Q`)), img = await seal(p.jpg);
    obj(n, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${W} ${H}] /Resources << /XObject << /Im0 ${n + 1} 0 R >> >> /Contents ${n + 2} 0 R >>`);
    obj(n + 1, [`<< /Type /XObject /Subtype /Image /Width ${p.w} /Height ${p.h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${img.length} >>\nstream\n`, img, '\nendstream']);
    obj(n + 2, [`<< /Length ${content.length} >>\nstream\n`, content, '\nendstream']);
  }
  let count = 3 + pages.length * 3, trailerExtra = '';
  if (lock) {
    obj(count, `<< /Filter /Standard /V 5 /R 6 /Length 256 /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV3 /Length 32 >> >> /StmF /StdCF /StrF /StdCF `
      + `/O ${pdfHex(lock.O)} /U ${pdfHex(lock.U)} /OE ${pdfHex(lock.OE)} /UE ${pdfHex(lock.UE)} /P ${lock.P} /Perms ${pdfHex(lock.Perms)} /EncryptMetadata true >>`);
    trailerExtra = ` /Encrypt ${count} 0 R /ID [${pdfHex(lock.id)} ${pdfHex(lock.id)}]`;
    count++;
  }
  const x = len;
  let xref = `xref\n0 ${count}\n0000000000 65535 f \n`;
  for (let i = 1; i < count; i++) xref += String(offs[i]).padStart(10, '0') + ' 00000 n \n';
  put(xref + `trailer\n<< /Size ${count} /Root 1 0 R${trailerExtra} >>\nstartxref\n${x}\n%%EOF\n`);
  return new Blob(parts, { type: 'application/pdf' });
}
async function s2File() {
  const pages = [];
  for (const p of s2.pages) {
    const cv = s2Look(p.base, s2.look);
    const b = await new Promise(r => cv.toBlob(r, 'image/jpeg', 0.85));
    pages.push({ jpg: new Uint8Array(await b.arrayBuffer()), w: cv.width, h: cv.height });
  }
  const d = new Date(), z = v => String(v).padStart(2, '0');
  const name = `Scan ${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())} ${z(d.getHours())}.${z(d.getMinutes())}.pdf`;
  const pass = $('s2Lock').checked ? $('s2Pass').value : '';
  const file = new File([await s2Pdf(pages, pass ? await pdfLock(pass) : null)], name, { type: 'application/pdf' });
  file.locked = !!pass;
  return file;
}
// Lock: the password must be at least 4 characters; it's never stored or sent anywhere
$('s2Lock').addEventListener('change', () => {
  $('s2Pass').hidden = !$('s2Lock').checked;
  if ($('s2Lock').checked) setTimeout(() => $('s2Pass').focus(), 50);
});
function s2LockOk() {
  if (!$('s2Lock').checked) return true;
  if ($('s2Pass').value.length >= 4) return true;
  toast('Type a password of 4 or more characters, or turn the lock off.');
  $('s2Pass').focus();
  return false;
}
$('s2Save').addEventListener('click', async () => {
  if (!s2 || !s2.pages.length || !s2LockOk()) return;
  const f = await s2File();
  if ((isIOS || isAndroid) && navigator.canShare && navigator.canShare({ files: [f] })) { try { await navigator.share({ files: [f] }); } catch (e) {} return; }
  await download(f);
  toast(`${f.name} saved to Downloads.`);
});
$('s2Send').addEventListener('click', async () => {
  if (!s2 || !s2.pages.length || !s2LockOk()) return;
  const to = s2.to, pages = s2.pages.length, f = await s2File();
  s2dlg.close();
  if (to === LINK || typeof to === 'string') deliver([f], to); // a one-time link, or a group
  else if (to) startSend(to, [f]);
  else openScanShare(f, pages);
});

// ---- Share a scanned PDF: rename it, pick several people (favourites first), a one-time link,
// save it, or hand it to another app
let ssFile = null;
const ssSheet = $('scanShare'), ssPicked = new Set();
function ssCurrent() { // the file under the name typed in the sheet
  let name = cleanFile($('ssName').value.trim() || ssFile.name.replace(/\.pdf$/i, ''));
  if (!/\.pdf$/i.test(name)) name += '.pdf';
  return name === ssFile.name ? ssFile : new File([ssFile], name, { type: 'application/pdf' });
}
function ssPerson(f, near) {
  const b = el('button', 'ss-p'); b.type = 'button';
  const tick = el('span', 'ss-tick'); tick.append(icon('check'));
  b.append(avatarOf(f), tick, el('span', '', nameOf(f) + (f.fav ? ' \u2605' : '')));
  b.title = near ? 'Nearby: they accept after checking the safety code' : (online(f.id) ? 'Has Drop open' : 'Gets it when they open Drop');
  b.addEventListener('click', () => {
    tap();
    if (ssPicked.has(f)) ssPicked.delete(f); else ssPicked.add(f);
    b.classList.toggle('on', ssPicked.has(f));
    ssSendLabel();
  });
  return b;
}
function ssSendLabel() {
  const n = ssPicked.size, btn = $('ssSend');
  btn.disabled = !n;
  btn.textContent = !n ? 'Pick who gets it' : n === 1 ? `Send to ${nameOf([...ssPicked][0])}` : `Send to ${n} people`;
}
function openScanShare(file, pages) {
  ssFile = file; ssPicked.clear();
  $('ssName').value = file.name.replace(/\.pdf$/i, '');
  $('ssMeta').textContent = `PDF · ${pages} ${pages === 1 ? 'page' : 'pages'} · ${fmtSize(file.size)}` + (file.locked ? ' · locked with a password (tell them the password another way)' : '');
  const fs = confirmedFriends(), favs = fs.filter(f => f.fav), rest = fs.filter(f => !f.fav), near = nearList();
  const fill = (id, list, isNear) => { const box = $(id); box.textContent = ''; for (const f of list) box.append(ssPerson(isNear ? nearFriend(f) : f, isNear)); };
  fill('ssFavs', favs); fill('ssFriends', rest); fill('ssNear', near, true); manyScanTiles(near); // many: an Everyone tile
  $('ssFavLabel').hidden = !favs.length; $('ssFriendLabel').hidden = !rest.length; $('ssNearLabel').hidden = !near.length;
  $('ssFriendLabel').textContent = favs.length ? 'Other friends' : 'Friends';
  $('ssNoPeople').hidden = !!(fs.length || near.length);
  $('ssApps').hidden = !(navigator.canShare && navigator.canShare({ files: [file] }));
  ssSendLabel();
  if (ssSheet.showModal) ssSheet.showModal(); else ssSheet.setAttribute('open', '');
}
$('ssSend').addEventListener('click', () => {
  if (!ssPicked.size) return;
  const f = ssCurrent(), who = [...ssPicked];
  ssSheet.close();
  manySplitSend(who, [f]); // each one gets their own transfer (many: nearby people go as one paced batch)
  if (who.length > 1) toast(`Sending ${f.name} to ${who.length} people.`);
});
$('ssLink').addEventListener('click', () => { const f = ssCurrent(); ssSheet.close(); createShare([f]); });
$('ssSave').addEventListener('click', async () => {
  const f = ssCurrent();
  if ((isIOS || isAndroid) && navigator.canShare && navigator.canShare({ files: [f] })) { try { await navigator.share({ files: [f] }); } catch (e) {} return; }
  await download(f);
  toast(`${f.name} saved to Downloads.`);
});
$('ssApps').addEventListener('click', async () => { try { await navigator.share({ files: [ssCurrent()] }); } catch (e) {} });
$('ssClose').addEventListener('click', () => ssSheet.close());

// ---- Viewer: see received photos and videos inside Drop before saving them
const VIEW_EXT = /\.(jpe?g|png|gif|webp|avif|bmp|heic|heif|mp4|m4v|mov|webm)$/i;
function previewable(m) { return /^(image|video)\//.test(m.type || '') || VIEW_EXT.test(m.name || ''); }
const isVideo = (m, f) => /^video\//.test(m.type || (f && f.type) || '') || /\.(mp4|m4v|mov|webm)$/i.test(m.name || '');
let vItems = [], vIndex = 0, vUrl = null, vX = null;
async function openViewer(x, start = -1) {
  tap();
  let files;
  try { files = await filesOf(x); } catch (e) { toast("Couldn't open the files. They may have been cleared."); return; }
  vItems = x.meta.map((m, i) => ({ m, i, file: files[i] })).filter(it => it.file && previewable(it.m));
  if (!vItems.length) { toast("Couldn't open the files. They may have been cleared."); return; }
  vX = x;
  vIndex = Math.max(0, vItems.findIndex(it => it.i === start));
  // the same save action as the card's main button
  $('vSave').textContent = isIOS && navigator.share ? 'Save to Photos' : isAndroid ? 'Save to Gallery' : 'Download';
  $('vShare').hidden = !(navigator.canShare && navigator.share) || isIOS;
  showItem();
  const v = $('viewer'); if (v.showModal) v.showModal(); else v.setAttribute('open', '');
}
function showItem() {
  if (vUrl) { URL.revokeObjectURL(vUrl); vUrl = null; }
  const { m, file } = vItems[vIndex];
  vUrl = URL.createObjectURL(file);
  const st = $('vStage'); st.textContent = '';
  const cant = () => {
    st.textContent = '';
    const box = el('div', 'v-cant');
    box.append(icon(isVideo(m, file) ? 'xfer' : 'image'), el('b', '', `This ${isVideo(m, file) ? 'video' : 'photo'} can't be shown in this browser`),
      el('small', '', `${m.fmt || 'This format'} isn't supported here. Save it and open it in your photos app.`));
    st.append(box);
  };
  let media;
  if (isVideo(m, file)) {
    media = el('video'); media.controls = true; media.playsInline = true; media.autoplay = true;
    media.addEventListener('error', cant);
  } else {
    media = el('img'); media.alt = m.name; media.decoding = 'async';
    media.addEventListener('error', cant);
  }
  media.src = vUrl;
  st.append(media);
  $('vName').textContent = m.name;
  $('vMeta').textContent = [m.fmt, fmtSize(m.size)].filter(Boolean).join(' · ') + (vItems.length > 1 ? ` · ${vIndex + 1} of ${vItems.length}` : '');
  $('vPrev').hidden = $('vNext').hidden = vItems.length < 2;
  $('vPrev').disabled = vIndex === 0; $('vNext').disabled = vIndex === vItems.length - 1;
}
function stepViewer(d) {
  const n = vIndex + d;
  if (n < 0 || n >= vItems.length) return;
  vIndex = n; showItem(); tap();
}
function closeViewer() { const v = $('viewer'); if (v.open) v.close(); }
$('viewer').addEventListener('close', () => {
  const vid = $('vStage').querySelector('video'); if (vid) vid.pause();
  $('vStage').textContent = '';
  if (vUrl) { URL.revokeObjectURL(vUrl); vUrl = null; }
  vItems = []; vX = null;
});
$('vClose').addEventListener('click', closeViewer);
$('vPrev').addEventListener('click', () => stepViewer(-1));
$('vNext').addEventListener('click', () => stepViewer(1));
$('vSave').addEventListener('click', () => { if (vX) saveAll(vX, isIOS && !!navigator.share); });
$('vShare').addEventListener('click', () => { if (vX) saveAll(vX, true); });
$('viewer').addEventListener('keydown', e => {
  if (e.key === 'ArrowLeft') { e.preventDefault(); stepViewer(-1); }
  else if (e.key === 'ArrowRight') { e.preventDefault(); stepViewer(1); }
});
// swipe left / right for the next / previous one, down to close
(() => {
  let sx = null, sy = 0;
  const stage = $('vStage');
  stage.addEventListener('touchstart', e => { if (e.touches.length === 1) { sx = e.touches[0].clientX; sy = e.touches[0].clientY; } else sx = null; }, { passive: true });
  stage.addEventListener('touchend', e => {
    if (sx === null) return;
    const t = e.changedTouches[0], dx = t.clientX - sx, dy = t.clientY - sy;
    sx = null;
    if (Math.abs(dx) > 50 && Math.abs(dx) > Math.abs(dy) * 1.4) stepViewer(dx < 0 ? 1 : -1);
    else if (dy > 110 && Math.abs(dy) > Math.abs(dx) * 1.4) closeViewer();
  }, { passive: true });
})();

// ---- Swipe a friend row left: Edit / Remove
const ROW_W = 240; // three swipe actions: Location, Edit, Remove
function closeRows(except) {
  document.querySelectorAll('.friend.open').forEach(li => { if (li !== except) { li.classList.remove('open'); li.querySelector('.f-inner').style.transform = ''; } });
}
function swipeRow(li, inner) {
  let x0 = null, y0 = 0, dx = 0, decided = false, horiz = false;
  inner.addEventListener('pointerdown', e => {
    if (e.pointerType === 'mouse') return;
    x0 = e.clientX; y0 = e.clientY; dx = li.classList.contains('open') ? -ROW_W : 0; decided = false; horiz = false;
  });
  inner.addEventListener('pointermove', e => {
    if (x0 === null) return;
    const mx = e.clientX - x0, my = e.clientY - y0;
    if (!decided) {
      if (Math.abs(mx) < 8 && Math.abs(my) < 8) return;
      decided = true; horiz = Math.abs(mx) > Math.abs(my) * 1.2;
      if (!horiz) { x0 = null; return; }
      li.classList.add('dragging'); try { inner.setPointerCapture(e.pointerId); } catch (err) {}
    }
    dx = Math.max(-ROW_W - 20, Math.min(0, (li.classList.contains('open') ? -ROW_W : 0) + mx));
    inner.style.transform = `translateX(${dx}px)`;
  });
  const end = () => {
    if (x0 === null) return;
    x0 = null; li.classList.remove('dragging');
    if (!horiz) return;
    li.swiped = true; setTimeout(() => { li.swiped = false; }, 60);
    const open = dx < -ROW_W / 3;
    li.classList.toggle('open', open);
    inner.style.transform = open ? `translateX(${-ROW_W}px)` : '';
    if (open) { closeRows(li); setPref('swiped', true); $('swipeHint').hidden = true; }
  };
  inner.addEventListener('pointerup', end);
  inner.addEventListener('pointercancel', end);
  // a drag isn't a tap; and tapping an open row closes it
  inner.addEventListener('click', e => {
    if (li.swiped || li.classList.contains('open')) { e.stopPropagation(); e.preventDefault(); if (!li.swiped) closeRows(); }
  }, true);
}
document.addEventListener('pointerdown', e => { if (!e.target.closest('.friend.open')) closeRows(); });

// ---- Swipe left / right on the page: next / previous tab
// Works anywhere on the screen (also the empty space under a short page); the page follows the finger.
(() => {
  let sx = null, sy = 0, st = 0, horiz = null, dx = 0, panel = null;
  const blocked = t => t.closest('.quick, .friend, .chips, input, select, textarea, dialog, .dock, .scanner, .lock, .x-files, .x-actions');
  document.addEventListener('touchstart', e => {
    sx = null;
    if (e.touches.length !== 1 || $('main').hidden || document.querySelector('dialog[open]') || blocked(e.target)) return;
    sx = e.touches[0].clientX; sy = e.touches[0].clientY; st = Date.now(); horiz = null; dx = 0; panel = $('tab-' + tab);
  }, { passive: true });
  document.addEventListener('touchmove', e => {
    if (sx === null) return;
    const mx = e.touches[0].clientX - sx, my = e.touches[0].clientY - sy;
    if (horiz === null) {
      if (Math.abs(mx) < 10 && Math.abs(my) < 10) return;
      horiz = Math.abs(mx) > Math.abs(my) * 1.3;
      if (!horiz) { sx = null; return; }
      panel.classList.remove('from-right', 'from-left'); panel.style.transition = 'none';
    }
    const i = TABS.indexOf(tab), edge = (mx > 0 && i === 0) || (mx < 0 && i === TABS.length - 1);
    dx = edge ? mx * 0.25 : mx; // no tab that way: a little give, then it springs back
    panel.style.transform = `translateX(${dx}px)`;
    panel.style.opacity = String(1 - Math.min(Math.abs(dx) / 700, 0.3));
  }, { passive: true });
  const end = () => {
    if (sx === null) return;
    sx = null;
    if (!horiz) return;
    const p = panel, i = TABS.indexOf(tab) + (dx < 0 ? 1 : -1);
    const flick = Date.now() - st < 300 && Math.abs(dx) > 30;
    const go = (Math.abs(dx) > window.innerWidth * 0.22 || flick) && i >= 0 && i < TABS.length;
    p.style.transition = 'transform .2s ease, opacity .2s ease';
    if (go) {
      p.style.transform = `translateX(${dx < 0 ? -70 : 70}px)`; p.style.opacity = '0';
      setTimeout(() => { p.style.transition = p.style.transform = p.style.opacity = ''; tap(); showTab(TABS[i]); }, 130);
    } else {
      p.style.transform = ''; p.style.opacity = '';
      setTimeout(() => { p.style.transition = ''; }, 220);
    }
  };
  document.addEventListener('touchend', end, { passive: true });
  document.addEventListener('touchcancel', end, { passive: true });
})();

// ---- Sheets: a grab handle, drag the top down to close, tap outside to close
document.querySelectorAll('dialog.sheet').forEach(d => {
  d.prepend(el('div', 'grab'));
  let y0 = null, dy = 0;
  const handles = [d.querySelector('.grab'), d.querySelector('.sheet-head')].filter(Boolean);
  for (const h of handles) {
    h.addEventListener('touchstart', e => { y0 = e.touches[0].clientY; dy = 0; }, { passive: true });
    h.addEventListener('touchmove', e => {
      if (y0 === null) return;
      dy = Math.max(0, e.touches[0].clientY - y0);
      d.style.transition = 'none'; d.style.transform = `translateY(${dy}px)`;
    }, { passive: true });
    h.addEventListener('touchend', () => {
      if (y0 === null) return;
      y0 = null; d.style.transition = 'transform .22s ease';
      if (dy > 110) { d.style.transform = 'translateY(100%)'; setTimeout(() => { if (d.open) d.close(); d.style.transform = ''; d.style.transition = ''; }, 200); }
      else d.style.transform = '';
    });
  }
  d.addEventListener('click', e => {
    if (e.target !== d) return;
    const r = d.getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) d.close();
  });
});
$('addSheet').addEventListener('close', () => { invite = null; });

// ---- You and settings: a list; each row opens its own page
function setPage(id, back = false) {
  document.querySelectorAll('#settingsSheet .spage').forEach(p => { p.hidden = p.id !== id; });
  const p = $(id);
  p.classList.remove('from-right', 'from-left'); void p.offsetWidth;
  if (id !== 'setMain') p.classList.add('from-right'); else if (back) p.classList.add('from-left');
  $('settingsTitle').textContent = p.dataset.title || '';
  $('settingsBack').hidden = id === 'setMain';
  settingsSheet.scrollTop = 0;
}
document.querySelectorAll('#settingsSheet [data-page]').forEach(b => b.addEventListener('click', () => { tap(); setPage(b.dataset.page); }));
$('settingsBack').addEventListener('click', () => setPage('setMain', true));
// Share Drop itself: a link and QR code to the app, for anyone
const appLink = location.origin + '/';
$('setShareApp').addEventListener('click', () => {
  $('appUrl').textContent = appLink.replace(/^https?:\/\//, '').replace(/\/$/, '');
  if (!$('appQr').firstChild) $('appQr').innerHTML = qrSvg(appLink);
});
$('appShare').addEventListener('click', async () => {
  tap();
  const data = { title: 'Drop', text: 'Send photos and files to me with Drop: full quality, phone to phone, encrypted.', url: appLink };
  if (navigator.share) { try { await navigator.share(data); } catch (e) {} return; }
  $('appCopy').click();
});
$('appCopy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(appLink); toast('Link copied. Paste it in any chat.'); }
  catch (e) { toast("Couldn't copy. Let them scan the code instead."); }
});
settingsSheet.addEventListener('close', () => setPage('setMain'));
$('setAdd').addEventListener('click', () => { settingsSheet.close(); openAdd(); });
function renderSetSubs() {
  const n = confirmedFriends().length;
  $('meSince').textContent = `This device · ${n} ${n === 1 ? 'friend' : 'friends'}`;
  const lock = { off: 'Off', bio: 'Face ID / fingerprint', pin: 'PIN' }[lockMode()] || 'Off';
  $('appSub').textContent = `Theme: ${THEME_NAME[themeNow()]} · App lock: ${lock}`;
  $('notifySub').textContent = !pushSupported() ? 'Not available in this browser'
    : Notification.permission === 'denied' ? 'Blocked in browser settings'
    : (Notification.permission === 'granted' && myPush) ? 'On' : 'Off';
  $('filesSub').textContent = pref('autoSave', false) && !isIOS ? 'Saved automatically' : 'Saved when you tap Save';
  renderKeyPage(); renderLogins();
}

// Settings: Where you're logged in
function lastOpen(seen) {
  const min = Math.max(0, Math.round((Date.now() + loginsSkew - seen) / 60000));
  if (min < 7) return 'Open now or just used';
  if (min < 60) return `Last open ${min} min ago`;
  const h = Math.round(min / 60);
  if (h < 24) return `Last open ${h} ${h === 1 ? 'hour' : 'hours'} ago`;
  return 'Last open ' + new Date(seen).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' });
}
function renderLogins() {
  const sid = login && login.sid, here = deviceLabel();
  const others = (logins || []).filter(l => l.sid !== sid);
  $('loginsSub').textContent = logins ? (others.length ? `This device and ${others.length} more` : 'Only this device') : 'This device';
  const row = (l, mine) => {
    const r = el('div', 'lrow'), round = el('span', 'round' + (mine ? ' green' : '')), t = el('span', 'row-text');
    round.append(icon(/phone/i.test(l.dev) ? 'phone' : 'box'));
    t.append(el('b', '', l.br ? `${l.dev} \u00b7 ${l.br}` : l.dev),
      el('small', mine ? 'ok' : '', mine ? 'This device' : lastOpen(l.seen)));
    if (l.since) t.append(el('small', '', 'Logged in ' + new Date(l.since).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' })));
    r.append(round, t);
    if (!mine) {
      const b = el('button', 'btn small quiet danger', 'Log out');
      b.type = 'button'; b.setAttribute('aria-label', `Log out ${l.dev} ${l.br}`);
      b.addEventListener('click', () => logOutOther(l, b));
      r.append(b);
    }
    return r;
  };
  $('loginsList').replaceChildren(row({ ...here, since: login && login.since }, true), ...others.map(l => row(l, false)));
  $('loginsOthers').hidden = others.length < 2;
  $('loginsNote').textContent = !backedUp()
    ? 'Backup is off, so this Drop user can only be on this device. Turn on backup to log in on another one.'
    : loginsErr || (logins ? (others.length ? '' : "You're not logged in anywhere else.") : 'Checking\u2026');
  $('loginsNote').hidden = !$('loginsNote').textContent;
  // Devices linked with a code are separate Drop users: shown so nothing is missing, managed as friends
  const linked = confirmedFriends().filter(f => f.mine);
  $('linkedBox').hidden = !linked.length;
  $('linkedList').replaceChildren(...linked.map(f => {
    const r = el('div', 'lrow'), t = el('span', 'row-text'), b = el('button', 'btn small quiet', 'Remove');
    t.append(el('b', '', nameOf(f)), el('small', online(f.id) ? 'ok' : '', online(f.id) ? 'Has Drop open' : 'Not open'));
    b.type = 'button'; b.setAttribute('aria-label', `Remove ${nameOf(f)}`);
    b.addEventListener('click', async () => { tap(); await removeFriend(f); renderLogins(); });
    r.append(avatarOf(f), t, b);
    return r;
  }));
}
const outNote = 'Received files not saved there are deleted. It happens right away if Drop is open there, or the next time it opens online.';
async function logOutOther(l, b) {
  tap();
  if (!confirm(`Log out ${l.dev}${l.br ? ' \u00b7 ' + l.br : ''}? ${outNote}`)) return;
  b.disabled = true;
  try {
    await loginApi(vault, { op: 'out', sid: l.sid });
    logins = (logins || []).filter(x => x.sid !== l.sid);
    nudgeLogins(); toast(`${l.dev} is logged out.`);
  } catch (e) { toast("Couldn't log it out. Check your connection and try again."); }
  b.disabled = false; renderLogins();
}
$('loginsOthers').addEventListener('click', async () => {
  tap();
  if (!login || !confirm(`Log out everywhere except this device? ${outNote}`)) return;
  const b = $('loginsOthers'); b.disabled = true;
  try {
    await loginApi(vault, { op: 'others', sid: login.sid });
    logins = (logins || []).filter(x => x.sid === login.sid);
    nudgeLogins(); toast('Logged out everywhere else.');
  } catch (e) { toast("Couldn't log them out. Check your connection and try again."); }
  b.disabled = false; renderLogins();
});
$('loginsHere').addEventListener('click', () => $('keyLeave').click());
document.querySelector('[data-page="setLogins"]').addEventListener('click', () => { renderLogins(); checkLogin(true); });

// Settings: Backup
function renderKeyPage() {
  const when = vault && vault.at ? new Date(vault.at).toLocaleString([], { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' }) : '';
  $('keySub').textContent = !backedUp() ? 'Off' : vault.dirty ? 'On · waiting to upload' : vault.pk ? 'On · passkey' : 'On · written key';
  $('keyStatus').textContent = !backedUp()
    ? 'Backup is off. If this browser forgets Drop, your friends are gone. Turn it on: your phone saves a passkey for Drop, and Face ID or your fingerprint brings everything back on any phone or browser.'
    : (vault.pk ? 'Backed up with a passkey in your password manager (iCloud Keychain or Google Password Manager). On a new phone or browser, open Drop, tap I already use Drop, and use Face ID or your fingerprint.'
      : 'Backed up with a written key. On a new phone or browser, open Drop, tap I already use Drop, then Use a written key.')
      + (vault.dirty ? ' The latest changes upload when you\u2019re online.' : ` Up to date (${when}).`)
      + ' Saving a new passkey logs you out on your other devices, and deletes received files not saved there.';
  $('keyNew').textContent = vault && vault.pk ? 'Save a new passkey' : 'Turn on backup';
  $('keyNew').hidden = !passkeysOk();
  $('keyWritten').textContent = passkeysOk() ? 'No passkeys? Use a written key instead' : 'Turn on backup with a written key';
}
// Back up under a new device key: a passkey (or a written key). Old users get a new key pair first.
async function turnOnBackup(written) {
  const raw = crypto.getRandomValues(new Uint8Array(20));
  const pk = written ? null : await makePasskey(raw, me.name); // first thing in the tap
  if (!written && !pk) { toast('No passkey saved, so backup is still off. Try again, or use a written key.'); return; }
  const upgraded = !vault;
  if (upgraded) await upgradeIdentity(raw, pk, written); else await renewVault(raw, pk, written);
  if (vault.dirty) toast("Saved here. The backup uploads when you're online.");
  else if (!written) toast('Backup is on. Face ID or your fingerprint brings Drop back anywhere.');
  if (written) { settingsSheet.close(); await showDeviceKey(keyText(raw), true); }
  if (upgraded) location.reload(); // listen on the new id
  renderKeyPage(); fySig = ''; renderHome();
}
for (const [id, written] of [['keyNew', false], ['keyWritten', true]]) $(id).addEventListener('click', async () => {
  tap();
  if (written && backedUp() && !confirm('Use a written key instead? Your current backup key stops working, and your other devices are logged out (received files not saved there are deleted).')) return;
  const b = $(id); b.disabled = true;
  try { await turnOnBackup(written); } catch (e) { toast("Couldn't turn on backup. Try again."); }
  finally { b.disabled = false; renderKeyPage(); }
});
$('keyLeave').addEventListener('click', async () => {
  tap();
  if (!backedUp()) { if (!confirm('Backup is off: removing Drop here loses your friends for good. Remove anyway?')) return; }
  else if (!confirm(`Remove Drop from this browser? Received files you haven\u2019t saved are deleted. ${vault.pk ? 'Your passkey' : 'Your written key'} brings this same you back in any browser.`)) return;
  if (vault && vault.dirty && !(await pushVault()) && !confirm("Your latest friends haven't uploaded yet (you're offline). Remove anyway?")) return;
  if (vault && login) { try { await loginApi(vault, { op: 'out', sid: login.sid }); nudgeLogins(); } catch (e) {} } // off the list
  await wipeLocal(); location.reload();
});
$('keyDelete').addEventListener('click', async () => {
  tap();
  const typed = prompt('Delete your Drop user everywhere? Your friends lose you, your backup is deleted, and this can\u2019t be undone. Type DELETE to confirm.');
  if ((typed || '').trim().toUpperCase() !== 'DELETE') return;
  for (const f of Object.values(friends).filter(f => f.confirmed && !f.temp)) await signal(f, { t: 'bye' }).catch(() => {});
  if (vault) { try { await vaultApi({ k: vault.k, auth: vault.auth, del: true }); nudgeLogins(); } catch (e) {} forgetPasskey(vault.pk); }
  await wipeLocal(); location.reload();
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
    if (inAppBrowser()) { // a user made here would be lost: open Drop in the phone's own browser instead
      $('setupNew').hidden = true; $('setupInApp').hidden = false;
      $('inAppCopy').addEventListener('click', async () => {
        try { await navigator.clipboard.writeText(location.href); toast('Link copied. Paste it in Safari or Chrome, or in Drop under Add a friend.'); } catch (e) { toast('Tap ⋯ and choose Open in browser.'); }
      });
      return;
    }
    // A friend's link opened in the browser, but Drop is already on this phone's Home Screen: the app
    // keeps its own friends, so take the link there instead of making a second user here
    if (!standalone() && (parseInvite(location.hash) || parseGet(location.hash))) {
      $('setupLink').hidden = false;
      $('setupLinkCopy').addEventListener('click', async () => {
        try { await navigator.clipboard.writeText(location.href); toast('Link copied. Open your Drop app, tap Add a friend, then Paste.'); }
        catch (e) { toast('Hold the address at the top of the browser to copy the link.'); }
      });
    }
    const guess = /iPhone/.test(navigator.userAgent) ? 'iPhone' : /iPad/.test(navigator.userAgent) ? 'iPad' : /Android/.test(navigator.userAgent) ? 'Android phone' : 'Laptop';
    $('setupName').value = guess;
    $('setupTyped').addEventListener('click', () => { $('setupNew').hidden = true; $('setupRestore').hidden = false; $('restoreKey').focus(); });
    $('setupBack').addEventListener('click', () => { $('setupRestore').hidden = true; $('setupNew').hidden = false; });
    if (!passkeysOk()) { $('setupHave').hidden = true; $('setupPasskeyHint').hidden = true; }
    let busy = false;
    const say = t => { $('setupMsg').hidden = !t; $('setupMsg').textContent = t || ''; };
    try { if (sessionStorage.getItem('drop-out')) { sessionStorage.removeItem('drop-out'); say('You were logged out here from another of your devices.'); } } catch (e) {}
    const made = await new Promise(res => {
      $('setupForm').addEventListener('submit', async e => {
        e.preventDefault();
        const n = cleanName($('setupName').value);
        if (!n || busy) return;
        busy = true; say('');
        const raw = crypto.getRandomValues(new Uint8Array(20));
        const pk = await makePasskey(raw, n); // the phone offers to save a passkey for Drop: that's the backup
        try { await makeMe(n, raw, pk); res(pk ? 'passkey' : 'none'); }
        catch (err) { busy = false; toast("Couldn't set up Drop here. Try again."); }
      });
      $('setupHave').addEventListener('click', async () => {
        if (busy) return;
        busy = true; say('');
        try {
          const { raw, pk } = await passkeyKey();
          say('Restoring…');
          await restoreFrom(raw, pk); res(null);
        } catch (err) { busy = false; say(err.message || "Couldn't restore. Try again."); }
      });
      $('restoreForm').addEventListener('submit', async e => {
        e.preventDefault();
        if (busy) return;
        busy = true; $('restoreMsg').hidden = false; $('restoreMsg').textContent = 'Restoring…';
        try { await restoreFrom($('restoreKey').value); res(null); }
        catch (err) { busy = false; $('restoreMsg').textContent = err.message || "Couldn't restore. Try again."; }
      });
    });
    $('setup').hidden = true;
    if (!made) toast(`Welcome back, ${me.name}. Your friends are here.`);
    else if (made === 'none') toast('Backup is off for now. Turn it on in Settings so you never lose your friends.');
  }
  $('main').hidden = false; $('tabs').hidden = false;
  loadHist();
  if (!(await store.usable())) toast("This browser can't keep received files (private window?). You can still send.");
  askPersist();
  // Received files from an earlier visit stay listed until you save and clear them
  restoreReceived().catch(() => {});
  connectRelay();
  render();
  refreshPush().then(() => { announce(); leavePushAddress(); });
  Promise.resolve(vault && vault.dirty && pushVault()).then(() => checkLogin(true)); // after the backup: logins are kept next to it
  locResume(); // share my location: carry on after a reload, or wipe the note of one that ended
  collectMailbox();
  openLink(location.hash);
  inboxBoot().then(restoreQueue).then(inboxResume).catch(() => {}); // uploads to Drop's server carry on (send and forget)
  takeShared().catch(() => {});
  appNames();
  setTimeout(appUpdate, 2500);
  dispatchEvent(new Event('drop-up')); // the Android app can hand over links and shared files now
}
// A Drop code or link opened from outside (the phone's camera, a chat): add the friend or get the files.
// Each link is acted on once, however it arrives (page load, hash change, or the installed app).
const linksOpened = new Set();
// A link or text handed over by the iPhone Shortcut "Share to Drop": /#share=<URL-encoded text>.
// Everything after # stays on the phone (browsers never send it to the server).
function parseShare(text) {
  const m = /#share=([^#]*)/.exec(String(text || ''));
  if (!m) return null;
  let t;
  try { t = decodeURIComponent(m[1]); } catch (e) { return null; }
  t = t.replace(/\r\n?/g, '\n').trim().slice(0, 100000);
  return t || null;
}
function openLink(text) {
  if (!me) return;
  if (locAppHash(text)) return; // opened by the Drop app on this phone
  const inv = parseInvite(text), get = !inv && parseGet(text), shared = !inv && !get && parseShare(text);
  if (!inv && !get && !shared) return;
  if (location.hash) history.replaceState(null, '', location.pathname);
  const key = inv ? 'a' + inv.p + inv.t : get ? 'g' + get.p + get.t : 's' + shared;
  if (linksOpened.has(key)) return;
  linksOpened.add(key);
  if (inv) useInvite(inv);
  else if (get) useGet(get);
  else { // a link or some text: send it like any other file
    const link = /^https?:\/\/\S+$/i.test(shared);
    chooseFriend([new File([shared + '\n'], link ? 'Shared link.txt' : 'Shared text.txt', { type: 'text/plain' })], 'share');
  }
}
window.addEventListener('hashchange', () => openLink(location.hash));
// Installed Drop on Android/desktop: a scanned link opens in the Drop window that is already open
// (manifest launch_handler: focus-existing), so the link arrives here instead of as a new page
if ('launchQueue' in window) window.launchQueue.setConsumer(p => { if (p && p.targetURL) { const go = () => (me ? openLink(p.targetURL) : setTimeout(go, 500)); go(); } });
// ================================================================ SHARE MY LOCATION (for a set time)
// One person chooses a friend and shares their live position with them for 15 minutes, an hour or
// 8 hours, and can stop at any moment. Only the person sharing can start it; nothing asks for it.
// Everything goes through signal(), so it's encrypted for that friend alone. Messages:
//   { t: 'loc', sid, until, lat?, lon?, acc?, at?, paused? }  a position ("started" before the first fix)
//   { t: 'locStop', sid }                                    sharing ended (Stop, or time ran out)
// A friend whose Drop is closed gets the latest position in our mailbox note (noteFor's `loc`: the
// position while sharing, null otherwise), so they see it when they open Drop. Stopping rewrites the
// note to null: nothing about location stays on any server once sharing ends.
// Honest limit: a web page only gets positions while it's open and on screen. When Drop is hidden
// we send the last known position marked "paused", and the friend's card says so.
// Hooks elsewhere: onRelay (loc / locStop / note), noteFor (loc), openFriend, the friend row's
// swipe actions, renderHome (cards), start (resume), plus #locBanner, #locSheet, #locCards in index.html.

// -- the parts with no page in them (tools/test-location.mjs runs these in Node)
// LOC-PURE-START
var LOC = (() => {
  const MIN = 60e3;
  const DURATIONS = [15 * MIN, 60 * MIN, 8 * 60 * MIN];
  const MAX_DUR = 8 * 60 * MIN;
  const HEARTBEAT = 20e3;   // send at least this often while on screen (even standing still)
  const MIN_GAP = 3e3;      // and never more often than this
  const NOTE_GAP = 2 * MIN; // mailbox note for a friend who isn't online: at most this often
  const SID = /^[A-Za-z0-9_-]{6,24}$/;
  const num = v => typeof v === 'number' && Number.isFinite(v);
  // Metres between two points (haversine)
  function dist(a, b) {
    const r = Math.PI / 180, dLat = (b.lat - a.lat) * r, dLon = (b.lon - a.lon) * r;
    const h = Math.sin(dLat / 2) ** 2 + Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin(dLon / 2) ** 2;
    return 2 * 6371e3 * Math.asin(Math.min(1, Math.sqrt(h)));
  }
  // Send this fix now? `sent` = { lat, lon, acc, sentAt } of the last one sent (or null)
  function shouldSend(sent, fix, now) {
    if (!fix) return false;
    if (!sent || !num(sent.lat)) return true;
    const gap = now - sent.sentAt;
    if (gap >= HEARTBEAT) return true;
    if (gap < MIN_GAP) return false;
    if (dist(sent, fix) >= Math.max(8, Math.min(fix.acc || 0, 60))) return true; // moved, and more than the fix's own error
    return num(sent.acc) && num(fix.acc) && fix.acc < sent.acc / 2;              // or a much sharper fix
  }
  // What we send: a position rounded to ~10 cm, accuracy in whole metres
  function payload(share, fix, paused) {
    const m = { sid: share.sid, until: share.until };
    if (fix) Object.assign(m, { lat: +fix.lat.toFixed(6), lon: +fix.lon.toFixed(6), acc: Math.round(Math.min(fix.acc || 0, 1e5)), at: fix.at });
    if (paused) m.paused = true;
    return m;
  }
  // A position from a friend, checked: returns a clean copy or null
  function clean(m, now) {
    if (!m || typeof m !== 'object' || typeof m.sid !== 'string' || !SID.test(m.sid)) return null;
    if (!num(m.until) || m.until <= now || m.until > now + MAX_DUR + 10 * MIN) return null;
    const out = { sid: m.sid, until: m.until, paused: m.paused === true };
    if (m.lat !== undefined || m.lon !== undefined) {
      if (!num(m.lat) || !num(m.lon) || Math.abs(m.lat) > 90 || Math.abs(m.lon) > 180) return null;
      out.lat = m.lat; out.lon = m.lon;
      out.acc = num(m.acc) && m.acc >= 0 ? Math.min(m.acc, 1e5) : null;
      out.at = num(m.at) ? Math.min(m.at, now) : now;
    }
    return out;
  }
  // The viewer's card for one friend after a message: cur = what we show now (or null), m = cleaned
  // message, ts = when they sent it. Returns the new state (or null: nothing to show).
  function merge(cur, m, ts, now) {
    if (cur && cur.until <= now) cur = null;
    if (!m) return cur;
    if (cur && ts < cur.ts) return cur; // older than what we have (the mailbox can lag)
    const same = cur && cur.sid === m.sid;
    const next = { ...m, ts, hidden: same ? cur.hidden : false };
    if (!num(m.lat) && same && num(cur.lat)) Object.assign(next, { lat: cur.lat, lon: cur.lon, acc: cur.acc, at: cur.at });
    return next;
  }
  // From a mailbox note: loc is a position, or null once they stopped
  function fromNote(cur, loc, ts, now) {
    if (loc === null) return cur && cur.ts <= ts ? null : (cur && cur.until > now ? cur : null);
    return merge(cur, clean(loc, now), ts, now);
  }
  function stopped(cur, sid) { return cur && cur.sid === sid ? null : cur; }
  // Normal links that open the Maps app (a fixed spot: the live one is the map in Drop)
  function mapsUrl(lat, lon, label, apple) {
    const ll = `${lat.toFixed(6)},${lon.toFixed(6)}`;
    return apple ? `https://maps.apple.com/?ll=${ll}&q=${encodeURIComponent(label || 'Location')}`
      : `https://www.google.com/maps/search/?api=1&query=${ll}`;
  }
  function ago(ms) {
    if (ms < 60e3) return 'just now';
    const m = Math.floor(ms / 60e3);
    if (m < 60) return `${m} min ago`;
    const h = Math.floor(m / 60);
    return m % 60 ? `${h} h ${m % 60} min ago` : `${h} h ago`;
  }
  function left(ms) {
    const m = Math.max(1, Math.ceil(ms / 60e3));
    if (m < 60) return `${m} min left`;
    const h = Math.floor(m / 60);
    return m % 60 ? `${h} h ${m % 60} min left` : `${h} h left`;
  }
  function accText(acc) {
    if (!num(acc)) return '';
    return acc < 1000 ? `within ${Math.max(1, Math.round(acc))} m` : `within ${(acc / 1000).toFixed(acc < 10e3 ? 1 : 0)} km`;
  }
  // The map: Web Mercator, in pixels at a zoom level (the whole world is 256 * 2^z across)
  function project(lat, lon, z) {
    const n = 256 * 2 ** z, s = Math.sin(Math.max(-85.05, Math.min(85.05, lat)) * Math.PI / 180);
    return { x: (lon + 180) / 360 * n, y: (0.5 - Math.log((1 + s) / (1 - s)) / (4 * Math.PI)) * n };
  }
  function unproject(x, y, z) {
    const n = 256 * 2 ** z, lon = x / n * 360 - 180;
    return { lat: Math.atan(Math.sinh(Math.PI * (1 - 2 * Math.max(0, Math.min(n, y)) / n))) * 180 / Math.PI, lon: ((lon + 180) % 360 + 360) % 360 - 180 };
  }
  const metresPerPx = (lat, z) => 40075016.7 * Math.cos(lat * Math.PI / 180) / (256 * 2 ** z);
  // Which map pictures (at level tz) cover a w x h view centred on c, seen at zoom z
  function tiles(c, w, h, z, tz) {
    const s = 256 * 2 ** (z - tz), n = 2 ** tz, out = [];
    for (let y = Math.max(0, Math.floor((c.y - h / 2) / s)); y <= Math.min(n - 1, Math.floor((c.y + h / 2) / s)); y++)
      for (let x = Math.floor((c.x - w / 2) / s); x <= Math.floor((c.x + w / 2) / s); x++) out.push({ x, y, wx: (x % n + n) % n, key: `${tz}/${x}/${y}` });
    return out;
  }
  // km/h over the last half minute of their path (0: standing still, or not enough to tell)
  function speed(pts, now) {
    const p = pts.filter(q => now - q.at < 30e3); if (p.length < 2) return 0;
    let d = 0; for (let i = 1; i < p.length; i++) d += dist(p[i - 1], p[i]);
    const t = (Math.max(p[p.length - 1].at, now - 5e3) - p[0].at) / 1000;
    return t >= 3 ? d / t * 3.6 : 0;
  }
  return { project, unproject, metresPerPx, tiles, speed, DURATIONS, MAX_DUR, HEARTBEAT, MIN_GAP, NOTE_GAP, dist, shouldSend, payload, clean, merge, fromNote, stopped, mapsUrl, ago, left, accText };
})();
// LOC-PURE-END

ICONS.pin = '<path d="M12 21s-6.5-5.6-6.5-11a6.5 6.5 0 0 1 13 0c0 5.4-6.5 11-6.5 11z"/><circle cx="12" cy="10" r="2.4"/>';
document.querySelectorAll('[data-ic=pin]').forEach(i => { i.innerHTML = svgOf('pin'); });

// -- sharing (this phone): fid -> { sid, until, sent, noteAt }
var locShares = new Map();
var locFix = null, locWatch = null, locTimer = null;
const locKeep = () => setPref('locOut', [...locShares].map(([fid, s]) => ({ fid, sid: s.sid, until: s.until, ...(s.app ? { app: true } : {}) })));
const locHere = () => [...locShares.values()].some(s => !s.app); // shares this page sends itself (not the Drop app)
const locSharingWith = fid => locShares.has(fid);

// What our mailbox note says about location (noteFor): the latest position while sharing, else null
function locNoteFor(fid) {
  const s = locShares && locShares.get(fid);
  if (!s || s.until <= Date.now()) return null;
  const f = friends[fid], w = pref('locWipe', []);
  if (f && !w.some(o => o.id === fid)) setPref('locWipe', [...w, { id: fid, pub: f.pub }]); // to clear when we stop
  if (s.app) return undefined; // the Drop app leaves its own note
  return LOC.payload(s, locFix, document.hidden);
}
// Rewrite our mailbox note for one friend now (latest position, or null once we stopped). One at a
// time per friend, so an older position can't land after the note that clears it.
var locPosting = new Map(); // fid -> the last write, as a promise
function locPostNote(f, keepalive = false) {
  const run = (locPosting.get(f.id) || Promise.resolve()).then(async () => {
    try {
      const note = noteFor(f.id);
      const env = await seal(f, { t: 'pushaddr', push: myPush, ...note });
      const r = await fetch('/api/mailbox', { method: 'POST', keepalive, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ to: f.id, from: me.id, env }) });
      if (r.ok && note.loc === null && locApp()) { // and the Drop app's own note, in case it couldn't
        const wipe = await seal(f, { t: 'locnote', loc: null }, false, true);
        const r2 = await fetch('/api/mailbox', { method: 'POST', keepalive, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ to: f.id, from: me.id, slot: 'loc', env: wipe }) });
        if (!r2.ok) return;
      }
      leftFor = ''; // the note changed: leavePushAddress rewrites it next time anyway
      if (r.ok && note.loc === null) setPref('locWipe', pref('locWipe', []).filter(o => o.id !== f.id)); // cleared
    } catch (e) {} // locWipeNotes tries again
  });
  locPosting.set(f.id, run);
  return run;
}
// Notes that may still hold a position (kept across reloads, with the key in case the friend is
// removed meanwhile): clear those we no longer share with, until the mailbox confirms it
function locWipeNotes() {
  if (!me) return;
  for (const o of pref('locWipe', [])) if (!locShares.has(o.id)) locPostNote(friends[o.id] || o);
}
setInterval(locWipeNotes, 60000);
window.addEventListener('online', locWipeNotes);
async function locSend(fid, paused = false) {
  const s = locShares.get(fid), f = friends[fid];
  if (!s || !f || s.app) return;
  const now = Date.now();
  const sent = await signal(f, { t: 'loc', ...LOC.payload(s, locFix, paused) });
  if (sent && locFix) s.sent = { ...locFix, sentAt: now };
  // closed Drop on their side (or we're going away): leave it in the mailbox too
  if (paused || !online(fid) || !sent) {
    if (paused || now - (s.noteAt || 0) >= LOC.NOTE_GAP) { s.noteAt = now; locPostNote(f, paused); }
  }
}
function locOnFix(p) {
  if (!p || !p.coords) return;
  locFix = { lat: p.coords.latitude, lon: p.coords.longitude, acc: p.coords.accuracy, at: Math.min(p.timestamp || Date.now(), Date.now()) };
  const now = Date.now();
  for (const [fid, s] of locShares) if (!s.app && LOC.shouldSend(s.sent, locFix, now)) locSend(fid);
  locBanner();
}
function locOnError(e) {
  if (e && e.code === 1) { // permission taken away
    toast('Location is turned off for Drop, so sharing stopped. Allow it in your browser settings to share again.');
    for (const [fid, s] of [...locShares]) if (!s.app) locEnd(fid, true);
  }
}
const GEO_OPTS = { enableHighAccuracy: true, maximumAge: 2000, timeout: 30000 };
function locWatchOn() {
  if (locShares.size && !locTimer) locTimer = setInterval(locTick, 8000);
  if (locWatch !== null || !locHere() || document.hidden || !navigator.geolocation) return;
  locWatch = navigator.geolocation.watchPosition(locOnFix, locOnError, GEO_OPTS);
  keepAwake(); // a phone that locks itself stops sharing
}
function locWatchOff() {
  if (locWatch !== null) { try { navigator.geolocation.clearWatch(locWatch); } catch (e) {} locWatch = null; }
}
// Every 8 s: end what ran out, keep sending while standing still, refresh the banner
function locTick() {
  const now = Date.now();
  for (const [fid, s] of locShares) {
    const f = friends[fid];
    if (!f || !f.confirmed || f.temp) { locEnd(fid, true, true); continue; }
    if (s.until <= now) { locEnd(fid, true); toast(`Stopped sharing your location with ${nameOf(f)}: time’s up.`); }
  }
  if (!locHere()) { if (locShares.size) locBanner(); return; }
  if (!document.hidden) {
    if (!locFix || now - locFix.at > 15e3) navigator.geolocation.getCurrentPosition(locOnFix, () => {}, GEO_OPTS);
    for (const [fid, s] of locShares) if (!s.app) if (LOC.shouldSend(s.sent, locFix, now) || (!s.sent && !locFix && now - (s.startAt || 0) > 30e3)) locSend(fid);
  }
  locBanner();
}
// Start sharing with a friend (only from a tap: the browser asks for location permission now)
function locStart(f, dur) {
  if (f && f.confirmed && !f.temp && locApp()) { locAppStart(f, dur); return; }
  if (!navigator.geolocation) { toast('This browser can’t share your location.'); return; }
  if (!f || !f.confirmed || f.temp) return;
  toast('Getting your location…');
  const go = p => {
    const now = Date.now();
    const old = locShares.get(f.id);
    locShares.set(f.id, { sid: old ? old.sid : rand(12), until: now + Math.min(dur, LOC.MAX_DUR), sent: null, noteAt: 0, startAt: now });
    locKeep();
    if (p) locOnFix(p); else locSend(f.id); // "started", position to follow
    locWatchOn(); locBanner(); renderLocFriend();
    toast(`${nameOf(f)} can see your location for ${LOC.left(Math.min(dur, LOC.MAX_DUR)).replace(' left', '')}. Keep Drop open.`);
  };
  navigator.geolocation.getCurrentPosition(go, e => {
    if (e && e.code === 1) toast('Drop wasn’t allowed to use your location. Allow it in your browser’s settings for this site, then try again.');
    else go(null); // no fix yet (indoors?): start anyway, the watch keeps trying
  }, GEO_OPTS);
}
// Stop sharing with one friend: tell them, and wipe the position from our mailbox note
function locEnd(fid, quiet = false, gone = false) {
  const s = locShares.get(fid);
  if (!s) return;
  locShares.delete(fid); locKeep();
  if (s.app && s.until > Date.now()) locAppStop(s.sid);
  const f = friends[fid];
  if (f && !gone) { // tell them (again until the relay takes it: it may still be connecting)
    const stop = (n = 0) => signal(f, { t: 'locStop', sid: s.sid }).then(ok => { if (!ok && n < 40) setTimeout(() => stop(n + 1), 3000); }, () => {});
    stop();
  }
  locWipeNotes();
  if (!locShares.size) { locWatchOff(); clearInterval(locTimer); locTimer = null; locFix = null; keepAwake(); }
  if (locShares.size && !locHere()) { locWatchOff(); locFix = null; keepAwake(); }
  if (!quiet && f) toast(`Stopped sharing your location with ${nameOf(f)}.`);
  locBanner(); renderLocFriend();
}
// The banner at the top while sharing: who can see it, time left, Stop
function locBanner() {
  const b = $('locBanner');
  if (!b) return;
  const on = locShares.size > 0;
  b.hidden = !on;
  document.querySelector('.top')?.classList.toggle('loc-on', on);
  if (!on) return;
  const names = [...locShares.keys()].map(fid => nameOf(friends[fid]));
  const who = names.length > 2 ? `${names.slice(0, -1).join(', ')} and ${names.at(-1)}` : names.join(' and ');
  const soonest = Math.min(...[...locShares.values()].map(s => s.until));
  $('locBannerWho').textContent = `${who} can see your location`;
  $('locBannerSub').textContent = `${LOC.left(soonest - Date.now())} · ${locHere() ? 'only while Drop is open on screen' : 'keeps going with Drop closed'}`
    + (locHere() && !locFix ? ' · finding you…' : '');
}
$('locBannerStop').addEventListener('click', () => {
  const n = locShares.size;
  for (const fid of [...locShares.keys()]) locEnd(fid, true);
  if (n) toast('Stopped sharing your location.');
});
// Going away: browsers stop location for hidden pages, so say "paused" with the last position
document.addEventListener('visibilitychange', () => {
  if (!locHere()) return;
  if (document.hidden) { locWatchOff(); for (const fid of locShares.keys()) locSend(fid, true); return; }
  locTick(); locWatchOn();
  for (const s of locShares.values()) s.sent = null; // back on screen: the next fix goes out at once, unpaused
  navigator.geolocation.getCurrentPosition(locOnFix, () => {}, { ...GEO_OPTS, maximumAge: 0 });
});
// After a reload: carry on with a share that hasn't run out; wipe the note of one that has
function locResume() {
  const now = Date.now();
  for (const o of pref('locOut', [])) {
    const f = friends[o.fid];
    if (!f || !o || typeof o.sid !== 'string') continue;
    if (o.until > now && f.confirmed && !f.temp) locShares.set(o.fid, { sid: o.sid, until: Math.min(o.until, now + LOC.MAX_DUR), sent: null, noteAt: 0, startAt: now, ...(o.app ? { app: true } : {}) });
  }
  locKeep(); locWipeNotes();
  if (!locShares.size) return;
  locWatchOn(); locBanner();
  setTimeout(() => { for (const fid of locShares.keys()) locSend(fid); }, 3000); // once the relay is up
}

// -- the friend sheet and the friend row: "Share my location" (or Stop)
function renderLocFriend() {
  const b = $('friendLoc'), f = editing && friends[editing.id];
  if (!b) return;
  b.hidden = !f || !f.confirmed || !!f.temp || !navigator.geolocation;
  if (!f) return;
  const s = locShares.get(f.id);
  $('friendLocText').textContent = s ? `Stop sharing my location (${LOC.left(s.until - Date.now())})` : 'Share my location';
  b.classList.toggle('danger', !!s);
}
$('friendLoc').addEventListener('click', () => {
  const f = editing && friends[editing.id];
  if (!f) return;
  if (locShares.has(f.id)) locEnd(f.id); else openLocSheet(f);
});
// ---- WITH DROP CLOSED: a web page can't use location once it's closed, so the Drop app (mobile/) has
// a small location service that can. The app opens this page with /#app=android.<secret>; from then on
// this page hands shares over with a link only that app opens. The secret proves the link came from
// here: without it the app asks first, so another website can't quietly start a share. The app gets,
// per share, one location-only key (locKeyBits), never our identity.
const APP_ID = 'com.houseofchirag.drop';
function locApp() { const a = pref('locApp', null); return isAndroid && a && typeof a.s === 'string' ? a : null; }
function locAppHash(text) {
  const m = /^#app=android\.([A-Za-z0-9_-]{20,64})(?:&off=([A-Za-z0-9_,-]{0,400}))?$/.exec(String(text || ''));
  if (text === '#appgone') { history.replaceState(null, '', location.pathname); if (locApp()) locAppGone(); return true; }
  if (!m) return false;
  history.replaceState(null, '', location.pathname);
  if (!isAndroid) return true;
  setPref('locApp', { s: m[1] });
  const off = (m[2] || '').split(',').filter(Boolean); // stopped there (its notification, or not allowed)
  for (const [fid, s] of [...locShares]) if (s.app && off.includes(s.sid)) { s.until = 0; locEnd(fid); }
  return true;
}
function locAppOpen(o) {
  const d = b64u(enc.encode(JSON.stringify({ v: 1, s: (locApp() || {}).s, me: me.id, ...o })));
  location.href = `intent://loc?d=${d}#Intent;scheme=houseofchirag-drop;package=${APP_ID};S.browser_fallback_url=${encodeURIComponent(location.origin + '/#appgone')};end`;
}
async function locAppStart(f, dur) {
  const now = Date.now(), old = locShares.get(f.id), sid = old && old.app ? old.sid : rand(12), until = now + Math.min(dur, LOC.MAX_DUR);
  const key = b64u(await locKeyBits(await pairKeys(f.id, f.pub), me.id, f.id));
  if (old && !old.app) locEnd(f.id, true);
  locShares.set(f.id, { sid, until, sent: null, noteAt: 0, startAt: now, app: true });
  locNoteFor(f.id); // remember to clear their note afterwards
  locKeep(); locWatchOn(); locBanner(); renderLocFriend();
  locAppOpen({ a: 'start', shares: [{ sid, until, key, to: f.id, name: nameOf(f) }] });
}
let locAppOff = null; // several at once go in one link
function locAppStop(sid) {
  if (!locApp()) return;
  if (locAppOff) { locAppOff.push(sid); return; }
  locAppOff = [sid];
  queueMicrotask(() => { const sids = locAppOff; locAppOff = null; locAppOpen({ a: 'stop', sids }); });
}
function locAppGone() { // the app was uninstalled: back to sharing from this page
  setPref('locApp', null);
  for (const [fid, s] of [...locShares]) if (s.app) locEnd(fid, true);
  toast('The Drop app isn\u2019t on this phone any more. Share again to do it from here, with Drop open.');
}

var locFor = null;
function openLocSheet(f) {
  if (!f || !f.confirmed || f.temp) return;
  if (locShares.has(f.id)) { if (confirm(`Stop sharing your location with ${nameOf(f)}?`)) locEnd(f.id); return; }
  locFor = f.id;
  $('locWho').textContent = `${nameOf(f)} will see where you are on a map, until the time runs out or you tap Stop. Nobody else can: it's encrypted for them alone.`;
  $('locLimit').textContent = locApp() ? 'This keeps going when Drop is closed or your phone is locked: the Drop app shares it for you, with a notification you can stop it from.' : isIOS
    ? 'Keep Drop open: it keeps the screen on for you, which uses more battery. iPhone stops a web page from using location when you switch apps or lock the phone: sharing pauses, and they see your last known location until you come back.'
    : 'Keep Drop open: it keeps the screen on for you, which uses more battery. A web page can only use location while it’s showing: if you switch apps or lock the phone, sharing pauses and they see your last known location until you come back.';
  const sh = $('locSheet'); if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
}
document.querySelectorAll('#locSheet [data-loc-min]').forEach(b => b.addEventListener('click', () => {
  const f = friends[locFor];
  $('locSheet').close();
  if ($('friendSheet').open) $('friendSheet').close();
  if (f) locStart(f, Number(b.dataset.locMin) * 60e3);
}));
$('locClose').addEventListener('click', () => $('locSheet').close());

// -- watching (a friend shares with us): fid -> { sid, until, lat, lon, acc, at, paused, ts, hidden }
var locIn = {};
(() => { const now = Date.now(); for (const [fid, s] of Object.entries(pref('locIn', {}) || {})) if (s && s.until > now) locIn[fid] = s; })();
function locSet(fid, next) {
  const had = locIn[fid];
  if (had && !next) locOver.add(had.sid);
  if (next && locOver.has(next.sid)) return; // it ended: this one was still on its way
  locTrack(fid, next); lmMoved(fid, next);
  if (next) locIn[fid] = next; else delete locIn[fid];
  setPref('locIn', locIn); // on this phone only, and gone once sharing ends
  if (had && (!next || next.sid !== had.sid)) noticeDrop('loc-' + had.sid);
  if (next) notice('loc-' + next.sid, fid, 'pin', 'Is sharing their location with you');
  if (next && (!had || had.sid !== next.sid) && !next.hidden) { const f = friends[fid]; if (f) { toast(`${nameOf(f)} is sharing their location with you.`); buzz(); } }
  renderLocCards();
}
function gotLoc(f, msg) {
  const skew = Date.now() - (msg.ts || Date.now()); // their clock may be a little off ours: use ours
  if (typeof msg.until === 'number') msg = { ...msg, until: msg.until + skew, ...(typeof msg.at === 'number' ? { at: msg.at + skew } : {}) };
  locSet(f.id, LOC.merge(locIn[f.id] || null, LOC.clean(msg, Date.now()), msg.ts || Date.now(), Date.now())); }
function gotLocStop(f, msg) {
  const cur = locIn[f.id];
  if (cur && cur.sid === msg.sid) { locSet(f.id, null); toast(`${nameOf(f)} stopped sharing their location.`); }
}
function gotLocNote(f, loc, ts) {
  if (loc !== null && (typeof loc !== 'object')) return;
  const cur = locIn[f.id] || null, next = LOC.fromNote(cur, loc, ts || 0, Date.now());
  if (next !== cur) locSet(f.id, next);
}
// -- the live map: a dot that moves as they do. Map pictures (OpenStreetMap) load only while it's
// open, straight from the viewer's phone, so the provider sees the area looked at but never who is
// sharing, or that anyone is. Their path is kept in memory only, and goes when sharing ends.
var locTrail = {};        // fid -> { sid, pts: [{ lat, lon, at }] }
var locOver = new Set();  // shares that ended: a late position doesn't bring one back
var lm = null;            // the open map: { fid, sid, z, c, dot, follow, ended, raf }
const lmBox = $('lmMap'), lmTiles = new Map(); // 'z/x/y' -> img
function locTrack(fid, s) {
  if (!s || typeof s.lat !== 'number') { if (!s) delete locTrail[fid]; return; }
  let t = locTrail[fid];
  if (!t || t.sid !== s.sid) t = locTrail[fid] = { sid: s.sid, pts: [] };
  const last = t.pts[t.pts.length - 1];
  if (last && (s.at <= last.at || (LOC.dist(last, s) < 3 && t.pts.length > 1))) { if (last && s.at > last.at) last.at = s.at; return; }
  t.pts.push({ lat: s.lat, lon: s.lon, at: s.at });
  if (t.pts.length > 600) t.pts.splice(1, 1);
}
function openLiveMap(fid) {
  const s = locIn[fid], f = friends[fid];
  if (!s || !f || typeof s.lat !== 'number') return;
  lm = { fid, sid: s.sid, z: 16, c: { lat: s.lat, lon: s.lon }, dot: { lat: s.lat, lon: s.lon }, acc: s.acc, follow: true, ended: false, raf: 0, bad: 0 };
  $('lmTitle').textContent = nameOf(f);
  const d = $('lmDot'); d.textContent = ''; d.append(avatarOf({ ...f, confirmed: false }));
  const sh = $('mapSheet'); if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
  lmDraw(); lmStatus(); keepAwake();
}
// A new position (or the end) for the friend on the map: glide there, about as WhatsApp does
function lmMoved(fid, s) {
  if (!lm || lm.fid !== fid) return;
  if (!s) { lm.ended = true; lmStatus(); return; }
  if (s.sid !== lm.sid) { lm.sid = s.sid; lm.ended = false; }
  if (typeof s.lat !== 'number') { lmStatus(); return; }
  cancelAnimationFrame(lm.raf);
  const from = { ...lm.dot }, to = { lat: s.lat, lon: s.lon }, m = lm, t0 = performance.now();
  m.acc = s.acc;
  const step = t => {
    if (lm !== m) return;
    const k = Math.min(1, Math.max(0, (t - t0) / 1000)), e = k * (2 - k);
    m.dot = { lat: from.lat + (to.lat - from.lat) * e, lon: from.lon + (to.lon - from.lon) * e };
    if (m.follow) m.c = { ...m.dot };
    lmDraw();
    if (k < 1) m.raf = requestAnimationFrame(step);
  };
  if (document.hidden || LOC.dist(from, to) > 3000) step(t0 + 1000); else m.raf = requestAnimationFrame(step);
  lmStatus();
}
function lmDraw() {
  if (!lm) return;
  const w = lmBox.clientWidth, h = lmBox.clientHeight;
  if (!w || !h) return;
  const c = LOC.project(lm.c.lat, lm.c.lon, lm.z), at = (la, lo) => { const p = LOC.project(la, lo, lm.z); return { x: p.x - c.x + w / 2, y: p.y - c.y + h / 2 }; };
  // the pictures this view needs; ones from the previous zoom stay underneath until these are in
  const tz = Math.max(2, Math.min(19, Math.round(lm.z))), need = LOC.tiles(c, w, h, lm.z, tz);
  const want = new Set(need.map(t => t.key));
  for (const t of need) if (!lmTiles.has(t.key)) {
    const i = new Image(256, 256);
    i.alt = ''; i.draggable = false; i.referrerPolicy = 'strict-origin-when-cross-origin'; // OpenStreetMap asks which site it's for (only drop's address is sent)
    i.tz = tz; i.tx = t.x; i.ty = t.y;
    i.addEventListener('load', () => { i.ok = true; i.classList.add('in'); if (lm) { lm.bad = 0; lmStatus(); lmDraw(); } });
    i.addEventListener('error', () => { i.remove(); if (lm) { lm.bad++; lmStatus(); } setTimeout(() => { if (lmTiles.get(t.key) === i) lmTiles.delete(t.key); }, 8000); });
    i.src = `https://tile.openstreetmap.org/${tz}/${t.wx}/${t.y}.png`;
    lmTiles.set(t.key, i); $('lmTiles').append(i);
  }
  const loading = need.some(t => !lmTiles.get(t.key).ok);
  for (const [k, i] of lmTiles) {
    if (!want.has(k) && (i.tz === tz || !loading || !i.ok)) { i.remove(); lmTiles.delete(k); continue; }
    const s = 256 * 2 ** (lm.z - i.tz);
    i.style.transform = `translate(${i.tx * s - c.x + w / 2}px, ${i.ty * s - c.y + h / 2}px) scale(${s / 256 + 0.002})`;
    i.style.zIndex = i.tz === tz ? 1 : 0;
  }
  const p = at(lm.dot.lat, lm.dot.lon);
  $('lmDot').style.transform = `translate(${p.x}px, ${p.y}px)`;
  const r = Math.min(4000, (lm.acc || 0) / LOC.metresPerPx(lm.dot.lat, lm.z)), a = $('lmAcc');
  a.setAttribute('cx', p.x); a.setAttribute('cy', p.y); a.setAttribute('r', r > 14 ? r : 0);
  const pts = (locTrail[lm.fid] || { pts: [] }).pts.slice(0, -1).map(q => at(q.lat, q.lon)); pts.push(p);
  $('lmPath').setAttribute('points', pts.length > 1 ? pts.map(q => `${q.x.toFixed(1)},${q.y.toFixed(1)}`).join(' ') : '');
  $('lmCentre').hidden = lm.follow;
}
function lmStatus() {
  if (!lm) return;
  const s = locIn[lm.fid], live = $('lmLive');
  if (lm.ended || !s) {
    live.textContent = 'Ended'; live.className = 'lm-live off';
    $('lmInfo').textContent = 'They stopped sharing, or the time ran out. This is where they were last.'; $('lmLeft').textContent = '';
    return;
  }
  const age = Date.now() - s.at, on = !s.paused && age < 90000;
  live.textContent = s.paused ? 'Paused' : on ? 'Live' : 'Waiting'; live.className = 'lm-live' + (on ? '' : ' off');
  const kmh = on ? LOC.speed((locTrail[lm.fid] || { pts: [] }).pts, Date.now()) : 0;
  $('lmInfo').textContent = [age < 60000 ? `Updated ${Math.max(0, Math.round(age / 1000))} s ago` : `Updated ${LOC.ago(age)}`, LOC.accText(s.acc), kmh >= 2 ? `${Math.round(kmh)} km/h` : ''].filter(Boolean).join(' \u00b7 ')
    + (s.paused ? '. Their Drop isn\u2019t on screen, so this is the last place it saw them.' : lm.bad > 3 ? '. The map pictures aren\u2019t loading: check your internet.' : '');
  $('lmLeft').textContent = LOC.left(s.until - Date.now());
}
setInterval(() => { if (lm) lmStatus(); }, 1000);
document.addEventListener('visibilitychange', () => { if (!document.hidden && lm) keepAwake(); }); // the browser drops it when we're hidden
function lmZoom(dz, x, y) { // around a point on the map (or the dot, while following)
  if (!lm) return;
  const w = lmBox.clientWidth, h = lmBox.clientHeight, z = Math.max(3, Math.min(19, lm.z + dz));
  if (lm.follow || x === undefined) { x = w / 2; y = h / 2; }
  const c = LOC.project(lm.c.lat, lm.c.lon, lm.z), k = 2 ** (z - lm.z), ox = x - w / 2, oy = y - h / 2;
  lm.c = LOC.unproject((c.x + ox) * k - ox, (c.y + oy) * k - oy, z); lm.z = z;
  lmDraw();
}
(() => { // drag to look around, pinch / wheel / double tap to zoom
  const ps = new Map(); let gap = 0;
  const pos = e => { const r = lmBox.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; };
  const spread = () => { const [a, b] = [...ps.values()]; return { d: Math.hypot(a.x - b.x, a.y - b.y) || 1, x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 }; };
  lmBox.addEventListener('pointerdown', e => { if (e.target.closest('button, a')) return; ps.set(e.pointerId, pos(e)); try { lmBox.setPointerCapture(e.pointerId); } catch (err) {} if (ps.size === 2) gap = spread().d; });
  lmBox.addEventListener('pointermove', e => {
    const o = ps.get(e.pointerId); if (!o || !lm) return;
    const p = pos(e);
    if (ps.size === 1) {
      const dx = p.x - o.x, dy = p.y - o.y;
      if (lm.follow && Math.hypot(dx, dy) < 6) return; // a tap isn't a drag
      lm.follow = false;
      const c = LOC.project(lm.c.lat, lm.c.lon, lm.z); lm.c = LOC.unproject(c.x - dx, c.y - dy, lm.z);
      ps.set(e.pointerId, p); lmDraw();
    } else if (ps.size === 2) { ps.set(e.pointerId, p); const s = spread(); lmZoom(Math.log2(s.d / gap), s.x, s.y); gap = s.d; }
  });
  const up = e => { ps.delete(e.pointerId); };
  lmBox.addEventListener('pointerup', up); lmBox.addEventListener('pointercancel', up);
  lmBox.addEventListener('wheel', e => { e.preventDefault(); const p = pos(e); lmZoom(Math.max(-0.5, Math.min(0.5, -e.deltaY / 300)), p.x, p.y); }, { passive: false });
  lmBox.addEventListener('dblclick', e => { if (e.target.closest('button, a')) return; const p = pos(e); lmZoom(1, p.x, p.y); });
  if ('ResizeObserver' in window) new ResizeObserver(() => lmDraw()).observe(lmBox);
})();
$('lmIn').addEventListener('click', () => lmZoom(1)); $('lmOut').addEventListener('click', () => lmZoom(-1));
$('lmCentre').addEventListener('click', () => { if (!lm) return; lm.follow = true; lm.c = { ...lm.dot }; lmDraw(); });
$('lmOpen').addEventListener('click', e => { if (lm) e.currentTarget.href = LOC.mapsUrl(lm.dot.lat, lm.dot.lon, nameOf(friends[lm.fid]), isIOS); });
$('lmClose').addEventListener('click', () => $('mapSheet').close());
$('mapSheet').addEventListener('close', () => { if (lm) cancelAnimationFrame(lm.raf); lm = null; for (const i of lmTiles.values()) i.remove(); lmTiles.clear(); keepAwake(); });
// Home: one card per friend sharing with us
var locSig = '';
function renderLocCards() {
  const box = $('locCards');
  if (!box || !locIn) return; // (render can run before this section has)
  const now = Date.now();
  for (const fid of Object.keys(locIn)) if (locIn[fid].until <= now || !friends[fid]) { noticeDrop('loc-' + locIn[fid].sid); delete locIn[fid]; setPref('locIn', locIn); locTrack(fid, null); lmMoved(fid, null); }
  const show = Object.entries(locIn).filter(([, s]) => !s.hidden);
  const sig = JSON.stringify(show.map(([fid, s]) => [fid, nameOf(friends[fid]), typeof s.lat, s.paused, LOC.left(s.until - now)]));
  const where = s => typeof s.lat === 'number' ? [`Updated ${LOC.ago(now - s.at)}`, LOC.accText(s.acc)].filter(Boolean).join(' \u00b7 ') : 'Waiting for their first position\u2026';
  if (sig === locSig) { box.querySelectorAll('.lc-where').forEach((p, i) => { const t = where(show[i][1]); if (p.textContent !== t) p.textContent = t; }); return; } // in place: a rebuild under a finger loses the tap
  locSig = sig; box.textContent = '';
  box.hidden = !show.length;
  for (const [fid, s] of show) {
    const f = friends[fid];
    const c = el('div', 'card loccard' + (s.paused ? ' paused' : ''));
    const head = el('div', 'lc-head');
    const t = el('div', 'lc-title');
    t.append(el('b', '', `${nameOf(f)} is sharing their location`), el('small', '', `${LOC.left(s.until - now)} · until ${new Date(s.until).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`));
    const x = el('button', 'fy-x', '×'); x.type = 'button'; x.setAttribute('aria-label', 'Hide');
    x.addEventListener('click', () => { locSet(fid, { ...locIn[fid], hidden: true }); toast('Hidden. It comes back if they share again.'); });
    head.append(avatarOf(f), t, x);
    c.append(head);
    const has = typeof s.lat === 'number';
    c.append(el('p', 'lc-where', where(s)));
    if (s.paused) c.append(el('p', 'lc-note', 'Sharing paused: their Drop isn’t on screen. This is the last place it saw them.'));
    if (has) {
      const go = el('button', 'btn lc-map'); go.type = 'button'; go.append(icon('pin'), el('span', '', 'Live map'));
      go.addEventListener('click', () => { tap(); openLiveMap(fid); });
      const a = el('a', 'btn quiet lc-map'); a.href = LOC.mapsUrl(s.lat, s.lon, nameOf(f), isIOS); a.target = '_blank'; a.rel = 'noopener noreferrer';
      a.addEventListener('click', () => { const n = locIn[fid]; if (n) a.href = LOC.mapsUrl(n.lat, n.lon, nameOf(f), isIOS); }); // where they are now
      a.append(el('span', '', 'Open in Maps'));
      const row = el('div', 'lc-acts'); row.append(go, a); c.append(row);
    }
    box.append(c);
  }
}
// ================================================================ end of SHARE MY LOCATION

// ================================================================ NOTIFICATIONS (the bell, top right)
// What happened, kept as a list on this device only: files offered / received / delivered, asks,
// reactions, friend requests, someone sharing their location. Tap one to go to it; slide it off
// (either way), press Delete or tap × to remove it. A removed one never comes back.
// notice(key, ...) is called from the places where things happen; one entry per key.
var notices = [], noticesGone = [];
var noticesReady = idb.get('notices').then(o => {
  const old = Date.now() - 30 * 864e5;
  if (o) { notices = (o.list || []).filter(n => n.at > old); noticesGone = o.gone || []; }
  renderBell();
}).catch(() => {});
const noticesSave = () => idb.set('notices', { list: notices, gone: noticesGone.slice(-300) }).catch(() => {});
async function notice(key, fid, ic, text, go = 'home', who = '') {
  await noticesReady;
  if (noticesGone.includes(key) || notices.some(n => n.key === key)) return;
  const open = $('bellSheet').open;
  notices.unshift({ key, fid, who: who || nameOf(friends[fid]), ic, text, go, at: Date.now(), read: false });
  notices = notices.slice(0, 60);
  noticesSave(); renderBell(); if (open) renderNotices();
}
// Gone because it's dealt with (answered, ended), or because the person removed it (then for good)
async function noticeDrop(key, forGood = false) {
  await noticesReady;
  const n = notices.length;
  notices = notices.filter(o => o.key !== key);
  if (forGood) noticesGone.push(key);
  if (notices.length === n && !forGood) return;
  noticesSave(); renderBell();
  if (!forGood && $('bellSheet').open) renderNotices();
}
// A transfer changed state (setState): offered, then how it ended
function noticeXfer(x) {
  if (manyHidden(x)) return; // sent to everyone nearby: one entry for the whole batch (manyStep)
  const k = 'x-' + x.xid, n = x.meta.length, what = n === 1 ? x.meta[0].name : `${n} files`;
  const f = friends[x.fid], who = nameOf(f || { name: x.fromName });
  if (x.state !== 'asked') noticeDrop(k + '-ask');
  if (x.state === 'asked') notice(k + '-ask', x.fid, 'down', `Wants to send you ${what}`, 'xfers', who);
  else if (x.state === 'done') notice(k + '-done', x.fid, x.dir === 'in' ? 'down' : 'check', x.dir === 'in' ? `Sent you ${what}` : `Received ${what} from you`, 'xfers', who);
  else if (x.state === 'declined' && x.dir === 'out') notice(k + '-no', x.fid, 'alert', `Declined ${what}`, 'xfers', who);
  else if (x.state === 'failed') notice(k + '-fail', x.fid, 'alert', x.dir === 'in' ? `Couldn\u2019t receive ${what}` : `Couldn\u2019t send ${what}`, 'xfers', who);
}
function renderBell() {
  const n = notices.filter(o => !o.read).length, b = $('bellBadge');
  b.hidden = !n; b.textContent = n > 9 ? '9+' : n;
  $('bellBtn').setAttribute('aria-label', n ? `Notifications, ${n} new` : 'Notifications');
}
function renderNotices() {
  const ul = $('bellList'); ul.textContent = '';
  $('bellEmpty').hidden = notices.length > 0;
  $('bellClear').hidden = $('bellHint').hidden = !notices.length;
  for (const n of notices) {
    const li = el('li', 'notice' + (n.read ? '' : ' new'));
    const main = el('button', 'n-main'); main.type = 'button';
    const t = el('span', 'row-text');
    t.append(el('b', '', n.who), el('small', '', n.text), el('small', 'n-time', LOC.ago(Date.now() - n.at)));
    const r = el('span', 'round'); r.append(icon(n.ic));
    main.append(r, t);
    main.addEventListener('click', () => { $('bellSheet').close(); showTab(n.go); });
    const x = el('button', 'fy-x', '\u00d7'); x.type = 'button'; x.setAttribute('aria-label', `Delete: ${n.who}, ${n.text}`);
    const off = dir => {
      if (li.classList.contains('off')) return;
      li.style.setProperty('height', li.offsetHeight + 'px'); li.offsetHeight; // from this height to none
      li.classList.add('off'); li.style.transform = `translateX(${dir * 110}%)`;
      noticeDrop(n.key, true);
      setTimeout(() => { li.remove(); if (!notices.length) renderNotices(); }, 300);
    };
    x.addEventListener('click', () => off(1));
    li.addEventListener('keydown', e => { if (e.key === 'Delete' || e.key === 'Backspace') { e.preventDefault(); const next = li.nextElementSibling || li.previousElementSibling; off(1); if (next) next.querySelector('.n-main').focus(); } });
    slideOff(li, off);
    li.append(main, x); ul.append(li);
  }
}
// Slide a row off with a finger or the mouse: past a third of its width, or a quick flick
function slideOff(li, off) {
  let x0 = null, y0 = 0, t0 = 0, dx = 0, on = false, slid = false;
  li.addEventListener('pointerdown', e => { if (e.button) return; x0 = e.clientX; y0 = e.clientY; t0 = Date.now(); dx = 0; on = slid = false; });
  li.addEventListener('pointermove', e => {
    if (x0 === null) return;
    dx = e.clientX - x0;
    if (!on) {
      const my = Math.abs(e.clientY - y0);
      if (Math.abs(dx) < 8 && my < 8) return;
      if (Math.abs(dx) < my * 1.2) { x0 = null; return; } // scrolling the list
      on = slid = true; li.classList.add('sliding'); try { li.setPointerCapture(e.pointerId); } catch (err) {}
    }
    li.style.transform = `translateX(${dx}px)`; li.style.opacity = String(1 - Math.min(0.7, Math.abs(dx) / li.offsetWidth));
  });
  const end = e => {
    if (x0 === null) return;
    x0 = null; li.classList.remove('sliding');
    if (!on) return;
    const far = Math.abs(dx) > li.offsetWidth / 3, flick = Math.abs(dx) > 40 && Math.abs(dx) / Math.max(1, Date.now() - t0) > 0.6;
    if (e.type === 'pointerup' && (far || flick)) off(Math.sign(dx));
    else { li.style.transform = ''; li.style.opacity = ''; }
  };
  li.addEventListener('pointerup', end); li.addEventListener('pointercancel', end);
  li.addEventListener('click', e => { if (slid) { e.preventDefault(); e.stopPropagation(); slid = false; } }, true); // a slide isn't a tap
  li.addEventListener('dragstart', e => e.preventDefault());
}
$('bellBtn').addEventListener('click', async () => {
  tap(); await noticesReady; renderNotices();
  const sh = $('bellSheet'); if (sh.showModal) sh.showModal(); else sh.setAttribute('open', '');
  for (const n of notices) n.read = true; // seen: the count goes, the highlight stays while it's open
  noticesSave(); renderBell();
});
$('bellClose').addEventListener('click', () => $('bellSheet').close());
$('bellSheet').addEventListener('click', e => { if (e.target === $('bellSheet')) $('bellSheet').close(); });
$('bellClear').addEventListener('click', () => { noticesGone.push(...notices.map(n => n.key)); notices = []; noticesSave(); renderBell(); renderNotices(); });
// ================================================================ end of NOTIFICATIONS

if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) navigator.serviceWorker.register('/sw.js').catch(() => {});
start();
window.__drop = { xfers, friends: () => friends, me: () => me, send: (fid, files) => startSend(friends[fid], files), inviteUrl: () => (invite ? inviteUrl() : null), newLink, requests, setPush: p => { myPush = validPush(p); renderPush(); leavePushAddress(true); }, collectMailbox,
  share: files => createShare(files), near: () => nearList(), nearSend: (id, files) => startSend(nearFriend(nearby.get(id)), files), react: (xid, r) => sendReaction(xfers.get(xid), r) }; // for debugging in the console
})();
