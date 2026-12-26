// Runs before Drop's own code, only inside the Android app: gives the page what Chrome would have
// (saving, sharing, notifications, keeping the screen on), done by the app. Drop itself is unchanged.
// INIT = { app, notif, bin } and window.DropNative come from Host.java; DropNative only exists on Drop's own address.
(() => {
  'use strict';
  const N = window.DropNative;
  if (!N || window.top !== window || window.__app) return;
  let next = 1; const waits = new Map();
  const call = (op, o = {}) => new Promise((res, rej) => { const id = next++; waits.set(id, { res, rej }); N.postMessage(JSON.stringify({ ...o, id, op })); });
  N.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.ev) { on(m); return; }
    const w = waits.get(m.id); if (!w) return;
    waits.delete(m.id);
    if (m.err) w.rej(Object.assign(new Error(m.err), { name: m.name || 'Error' })); else w.res(m);
  };
  let notif = INIT.notif;
  function on(m) {
    if (m.ev === 'notif') notif = m.notif;
    if (m.ev === 'push') dispatchEvent(new Event('drop-push'));
    if (m.ev === 'hash') { if (location.hash === m.hash) dispatchEvent(new HashChangeEvent('hashchange')); else location.hash = m.hash; }
    if (m.ev === 'shared') takeShared();
  }
  const def = (o, k, v) => Object.defineProperty(o, k, { configurable: true, get: () => v });

  // ---- files out: streamed to the app about 1 MB at a time, so a long video never has to fit in memory
  const CH = 1 << 20;
  async function put(blob, name, dest) {
    const { h } = await call('open', { name: name || 'file', type: blob.type || '', dest });
    try {
      for (let at = 0; at < blob.size; at += CH) {
        const part = new Uint8Array(await blob.slice(at, at + CH).arrayBuffer());
        if (INIT.bin) {
          const b = new Uint8Array(8 + part.length), v = new DataView(b.buffer), id = next++;
          v.setInt32(0, h); v.setInt32(4, id); b.set(part, 8);
          await new Promise((res, rej) => { waits.set(id, { res, rej }); N.postMessage(b.buffer); });
        } else { let s = ''; for (let i = 0; i < part.length; i += 8192) s += String.fromCharCode(...part.subarray(i, i + 8192)); await call('b64', { h, d: btoa(s) }); }
      }
      return await call('close', { h });
    } catch (e) { call('abort', { h }).catch(() => {}); throw e; }
  }
  const blobs = new Map(), make = URL.createObjectURL.bind(URL), drop = URL.revokeObjectURL.bind(URL);
  URL.createObjectURL = b => { const u = make(b); blobs.set(u, b); return u; };
  URL.revokeObjectURL = u => { blobs.delete(u); drop(u); };
  const saves = new Set(); // saving now: the app stays alive until these are written
  const save = (b, name) => { const p = put(b, name, 'save').catch(e => call('toast', { text: 'Couldn\u2019t save ' + name + ': ' + e.message })); saves.add(p); p.finally(() => { saves.delete(p); tell(); }); tell(); };
  document.addEventListener('click', e => {
    const a = e.target.closest && e.target.closest('a[download]'); if (!a || !blobs.has(a.href)) return;
    e.preventDefault(); save(blobs.get(a.href), a.download);
  }, true);
  const click = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function () { if (this.hasAttribute('download') && blobs.has(this.href)) save(blobs.get(this.href), this.download); else click.call(this); };

  Navigator.prototype.canShare = d => !!d && (!d.files || d.files.length > 0) && !!(d.files || d.url || d.text || d.title);
  Navigator.prototype.share = async d => {
    const files = [];
    for (const f of d.files || []) files.push((await put(f, f.name, 'share')).token);
    await call('share', { files, text: [d.text, d.url].filter(Boolean).join('\n'), title: d.title || '' });
  };
  if (navigator.clipboard) { navigator.clipboard.writeText = t => call('copy', { text: String(t) }).then(() => {}); navigator.clipboard.readText = () => call('paste').then(m => m.text); }
  def(Navigator.prototype, 'standalone', true); // installed: no "add to your home screen" hints
  def(Navigator.prototype, 'wakeLock', { request: async () => { await call('awake', { on: true }); const l = new EventTarget(); l.release = async () => { await call('awake', { on: false }); l.dispatchEvent(new Event('release')); }; return l; } });

  // ---- notifications: the same push addresses the site's server already sends to
  const buf = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)).buffer;
  const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  const sub = m => m.endpoint ? { endpoint: m.endpoint, options: { userVisibleOnly: true, applicationServerKey: buf(m.key) }, toJSON: () => ({ endpoint: m.endpoint, expirationTime: null, keys: { p256dh: m.p256dh, auth: m.auth } }), unsubscribe: () => call('pushOff').then(() => true) } : null;
  const reg = {
    pushManager: { getSubscription: () => call('pushGet').then(sub), subscribe: o => call('pushOn', { key: typeof o.applicationServerKey === 'string' ? o.applicationServerKey : b64(o.applicationServerKey.buffer ? o.applicationServerKey.slice() : o.applicationServerKey) }).then(sub) },
    showNotification: (title, o = {}) => call('notify', { title, body: o.body || '', tag: o.tag || 'drop' }).then(() => {}),
    getNotifications: async () => [], unregister: async () => true, update: async () => {}, active: null, addEventListener() {},
  };
  const sw = new EventTarget(); sw.ready = Promise.resolve(reg); sw.controller = null; sw.register = sw.getRegistration = async () => reg; sw.getRegistrations = async () => [reg];
  def(Navigator.prototype, 'serviceWorker', sw); // the app keeps Drop's files itself, so none is needed
  window.PushManager = function PushManager() {};
  window.Notification = class Notification {
    constructor(title, o = {}) { reg.showNotification(title, o); }
    static get permission() { return notif; }
    static async requestPermission() { notif = (await call('notifAsk')).notif; return notif; }
    close() {} addEventListener() {}
  };

  // ---- files shared to Drop from another app
  async function takeShared() {
    const { files, text } = await call('shared'), out = [];
    for (const f of files) try { const r = await fetch('/__app/shared/' + f.i); if (r.ok) out.push(new File([await r.blob()], f.name, { type: f.type })); } catch (e) {}
    if (!out.length && text) out.push(new File([text + '\n'], /^https?:\/\/\S+$/i.test(text) ? 'Shared link.txt' : 'Shared text.txt', { type: 'text/plain' }));
    if (files.length && !out.length) call('toast', { text: 'Couldn\u2019t open those files.' });
    if (out.length) dispatchEvent(new CustomEvent('drop-shared', { detail: out }));
  }

  // ---- what the app needs to know from the page
  let active = 0, text = '', told = '';
  function tell() { const n = active + saves.size, t = active ? text : saves.size ? 'Saving files' : ''; const k = n + t; if (k !== told) { told = k; call('busy', { n, text: t }).catch(() => {}); } }
  let namesSent = '';
  window.__app = {
    version: INIT.app,
    busy(n, t) { active = n; text = t; tell(); },
    names(o) { const s = JSON.stringify(o); if (s !== namesSent) { namesSent = s; call('names', { names: o }).catch(() => {}); } },
    back() { // the phone's back button: close what's on top
      const d = [...document.querySelectorAll('dialog[open]')].pop(); if (!d) return false;
      const e = new Event('cancel', { cancelable: true }); if (d.dispatchEvent(e)) d.close(); return true;
    },
  };
  const theme = () => { const c = getComputedStyle(document.documentElement).getPropertyValue('--bg').trim(); if (/^#[0-9a-f]{6}$/i.test(c)) call('theme', { color: c }).catch(() => {}); };
  addEventListener('load', () => { if (window.__drop) call('loaded').catch(() => {}); theme(); new MutationObserver(theme).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] }); });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', theme);
  addEventListener('drop-up', () => call('up').then(() => {}));
})();
