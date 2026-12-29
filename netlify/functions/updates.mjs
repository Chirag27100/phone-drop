// Drop updates: which devices want to hear "a new version of Drop is ready" while Drop is closed.
// Stored with Netlify Blobs.
//
//   POST /api/updates  { sub, v }   this device's push address, and the version it runs
//
// Only devices with notifications on leave an address. It is kept without a name, a Drop id or
// anything else that says whose it is. It goes when the device stops accepting notifications, or
// after 90 days without opening Drop. update-notice.mjs sends the notification after a release.

import { createHash } from 'node:crypto';
import { getStore } from '@netlify/blobs';
import { validSub, sendPush } from './ping.mjs';

const DAY = 864e5, KEEP = 90 * DAY;
const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});

export default async req => {
  if (req.method !== 'POST') return json({ ok: false }, 405);
  let body;
  try { body = await req.json(); } catch { return json({ ok: false }, 400); }
  const { sub, v } = body || {};
  if (!validSub(sub) || !Number.isInteger(v) || v < 1 || v > 1e6) return json({ ok: false }, 400);
  const key = 'd/' + createHash('sha256').update(sub.endpoint).digest('hex');
  await getStore('drop-updates').setJSON(key, { sub: { endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } }, v, at: Date.now() });
  return json({ ok: true });
};

// The site now serves version `latest`: tell each device that hasn't got it, once. A run that's cut
// short carries on next time, because each device is marked as it's told.
export async function tell(latest) {
  const store = getStore('drop-updates');
  const was = await store.get('told', { type: 'json' }).catch(() => null);
  if (!(latest > ((was && was.v) || 0))) return null;
  const { blobs } = await store.list({ prefix: 'd/' });
  let told = 0, gone = 0, failed = 0;
  const one = async key => {
    const d = await store.get(key, { type: 'json' });
    if (!d) return;
    if (Date.now() - d.at > KEEP) { gone++; await store.delete(key); return; }
    if (d.v >= latest) return; // it already has this version, or was told
    const r = await sendPush(d.sub, { t: 'drop', from: 'update', k: 'update' }, DAY);
    if (r.gone) { gone++; await store.delete(key); return; }
    if (!r.ok && !d.tries) { failed++; await store.setJSON(key, { ...d, tries: 1 }); return; } // once more next time
    if (r.ok) told++;
    await store.setJSON(key, { sub: d.sub, v: latest, at: d.at });
  };
  for (let i = 0; i < blobs.length; i += 25) await Promise.all(blobs.slice(i, i + 25).map(b => one(b.key).catch(() => { failed++; })));
  if (!failed) await store.setJSON('told', { v: latest, at: Date.now() });
  return { told, gone, failed };
}

export const config = { path: '/api/updates' };
