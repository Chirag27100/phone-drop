// Drop notifications: wake a friend's phone ("Chirag wants to send you 3 files").
//
//   GET  /api/ping   -> { key }  the public push key the page subscribes with
//   POST /api/ping   { sub, from, count } -> pushes to that subscription
//
// It sees only a push address, an opaque friend id and a number: no names, no files. A push
// address only exists for phones that turned notifications on, and only their friends get it
// (over Drop's encrypted messages). Keys: VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY, set once with
// tools/setup-push.mjs.

import webpush from 'web-push';

// Only the browsers' real push services (so this can't be used to call arbitrary URLs)
const PUSH_HOSTS = [/(^|\.)googleapis\.com$/, /(^|\.)push\.apple\.com$/, /(^|\.)push\.services\.mozilla\.com$/, /(^|\.)notify\.windows\.com$/];

const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});

const hostOf = sub => { try { return new URL(sub.endpoint).hostname; } catch { return ''; } };
export const validSub = sub => !!(sub && typeof sub.endpoint === 'string' && sub.endpoint.startsWith('https://') && sub.endpoint.length < 1000
  && PUSH_HOSTS.some(r => r.test(hostOf(sub))) && sub.keys && typeof sub.keys.p256dh === 'string' && typeof sub.keys.auth === 'string'
  && sub.keys.p256dh.length < 200 && sub.keys.auth.length < 100);
export async function sendPush(sub, payload, TTL = 15 * 60) {
  const pub = process.env.VAPID_PUBLIC_KEY, priv = process.env.VAPID_PRIVATE_KEY, host = hostOf(sub);
  try {
    webpush.setVapidDetails(process.env.URL || 'https://example.com', pub, priv); // URL: this site's address (set by Netlify)
    await webpush.sendNotification({ endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } }, JSON.stringify(payload),
      { TTL, urgency: 'high' });
    console.log('ping sent', host);
    return { ok: true };
  } catch (e) {
    console.log('ping failed', host, e.statusCode || 0, String(e.body || e.message || '').slice(0, 200));
    // 404/410: that phone turned notifications off or reinstalled; the sender forgets the address
    return { ok: false, gone: e.statusCode === 404 || e.statusCode === 410, status: e.statusCode || 0 };
  }
}

export default async req => {
  const pub = process.env.VAPID_PUBLIC_KEY, priv = process.env.VAPID_PRIVATE_KEY;
  if (!pub || !priv) return json({ ok: false, err: 'Notifications are not set up on this site yet.' }, 503);
  if (req.method === 'GET') return json({ key: pub });
  if (req.method !== 'POST') return json({ ok: false }, 405);

  let body;
  try { body = await req.json(); } catch { return json({ ok: false, err: 'bad request' }, 400); }
  const sub = body && body.sub;
  if (!validSub(sub)) return json({ ok: false, err: 'bad subscription' }, 400);

  return json(await sendPush(sub, {
    t: 'drop',
    from: String(body.from || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32),
    count: Math.max(0, Math.min(10000, Number(body.count) || 0)),
    k: ['files', 'resume', 'ready', 'react', 'ask', 'loc'].includes(body.kind) ? body.kind : 'files', // what the ping is about
  }));
};

export const config = { path: '/api/ping' };
