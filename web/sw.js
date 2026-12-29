// Drop service worker: opens instantly (and offline), lets Drop be installed, shows notifications
// ("Chirag wants to send you 3 files"), streams saved files on laptops, and receives Share -> Drop.
const CACHE = 'phone-drop-v52';
const SHELL = ['/', '/drop.js', '/drop.css', '/theme-boot.js', '/store-worker.js', '/manifest.webmanifest',
  '/icons/icon-192.png', '/icons/icon-512.png', '/icons/apple-touch-icon.png',
  '/vendor/mqtt-lite-1.0.js', '/vendor/qrcode-1.4.4.min.js', '/vendor/jsQR-1.4.0.js'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', e => {
  const req = e.request;
  const url = new URL(req.url);
  if (url.origin !== location.origin) return;
  // Share -> Drop (Android): keep the shared files for the page, then open it
  if (req.method === 'POST' && url.pathname === '/share') { e.respondWith(takeShare(req)); return; }
  if (req.method !== 'GET' || url.pathname.startsWith('/api/')) return;
  if (url.pathname.startsWith('/save/')) { e.respondWith(saveFromStorage(url)); return; }
  // The page: network first (fresh code), cache when offline
  if (req.mode === 'navigate') {
    e.respondWith(fetch(req)
      .then(res => { if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put('/', copy)); } return res; })
      .catch(() => caches.match('/')));
    return;
  }
  // Libraries (version in the name) and icons: cache first
  if (url.pathname.startsWith('/vendor/') || url.pathname.startsWith('/icons/')) {
    e.respondWith(caches.match(req).then(hit => hit || fetch(req).then(res => {
      if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(req, copy)); }
      return res;
    })));
    return;
  }
  // Drop's own code changes without a new name: network first
  e.respondWith(fetch(req)
    .then(res => { if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(req, copy)); } return res; })
    .catch(() => caches.match(req)));
});

// ---- notifications (sent by /api/ping, or update-notice after a release): the push carries only a friend id, a count and a kind
function friendName(id) {
  return new Promise(res => {
    try {
      const r = indexedDB.open('pr-drop', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onerror = () => res('');
      r.onsuccess = () => {
        try {
          const g = r.result.transaction('kv').objectStore('kv').get('friends');
          g.onsuccess = () => { const f = (g.result || {})[id]; res(f ? String(f.nick || f.name || '') : ''); };
          g.onerror = () => res('');
        } catch (e) { res(''); }
      };
    } catch (e) { res(''); }
  });
}
self.addEventListener('push', e => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (err) {}
  e.waitUntil((async () => {
    const name = (await friendName(d.from)) || 'A friend';
    const what = d.count ? `${d.count} ${d.count === 1 ? 'file' : 'files'}` : 'files';
    const body = d.from === 'test' ? 'Notifications work. Friends can now ping this device.'
      : d.k === 'update' ? 'A new version of Drop is ready. Tap to update.'
      : d.k === 'resume' ? `${name}'s transfer with you is paused. Tap to open Drop and continue.`
      : d.k === 'ready' ? `${name} opened Drop and is ready for the ${what} you queued. Tap to send them now.`
      : d.k === 'react' ? `${name} reacted to the files you sent. Tap to see.`
      : d.k === 'ask' ? `${name} is asking you for some files. Tap to choose them.`
      : d.k === 'loc' ? `${name} is sharing their location with you. Tap to see it.`
      : !d.k || d.k === 'files' ? `${name} wants to send you ${what}. Tap to open Drop.`
      : `${name} has something for you. Tap to open Drop.`; // a kind newer than this version
    await self.registration.showNotification('Drop', {
      body, tag: (d.k === 'loc' ? 'drop-loc-' : 'drop-') + (d.from || 'x'), renotify: true, // a location never replaces files on offer
      icon: '/icons/icon-192.png', badge: '/icons/favicon-32.png', data: { url: '/', k: d.k },
    });
  })());
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true })
    .then(list => {
      if (!list.length) return self.clients.openWindow('/'); // opens the new version by itself
      if ((e.notification.data || {}).k === 'update') list[0].postMessage({ t: 'update' }); // the page asks to update
      return list[0].focus();
    }));
});

// ---- save a received file of any size (laptops): streamed straight from Drop's storage into
// Downloads. Anything wrong answers 204, which leaves the Drop page where it is.
async function saveFromStorage(url) {
  try {
    const name = decodeURIComponent(url.pathname.slice('/save/'.length));
    if (!/^[A-Za-z0-9_-]+-\d+$/.test(name)) return new Response(null, { status: 204 });
    const dir = await (await navigator.storage.getDirectory()).getDirectoryHandle('drop');
    const file = await (await dir.getFileHandle(name)).getFile();
    const real = (url.searchParams.get('name') || 'file').replace(/[\r\n"\\]/g, '_').slice(0, 180);
    const type = /^[\w.+-]+\/[\w.+-]+$/.test(url.searchParams.get('type') || '') ? url.searchParams.get('type') : 'application/octet-stream';
    return new Response(file.stream(), { headers: {
      'Content-Type': type, 'Content-Length': String(file.size), 'Cache-Control': 'no-store',
      'Content-Disposition': `attachment; filename="${real.replace(/[^\x20-\x7e]/g, '_')}"; filename*=UTF-8''${encodeURIComponent(real)}`,
    } });
  } catch (e) { return new Response(null, { status: 204 }); }
}

// ---- Share -> Drop (Android, Drop installed): files shared from Gallery or any app
async function takeShare(req) {
  try {
    const fd = await req.formData();
    const files = fd.getAll('files').filter(f => f && typeof f === 'object' && 'size' in f);
    const text = ['title', 'text', 'url'].map(k => fd.get(k)).filter(v => typeof v === 'string' && v.trim()).join('\n');
    if (!files.length && text) files.push(new File([text], 'Shared text.txt', { type: 'text/plain' }));
    await new Promise((res, rej) => {
      const r = indexedDB.open('pr-drop', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onerror = () => rej(r.error);
      r.onsuccess = () => {
        const t = r.result.transaction('kv', 'readwrite');
        t.objectStore('kv').put({ files, at: Date.now() }, 'shared');
        t.oncomplete = res; t.onerror = () => rej(t.error);
      };
    });
  } catch (e) { /* nothing kept: Drop just opens */ }
  return Response.redirect('/?shared=1', 303);
}
