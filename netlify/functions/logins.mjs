// Drop logins: every browser where one Drop user is logged in, so they can see them and log one out.
// Kept next to the user's encrypted backup (vault.mjs), in the same store.
//
//   POST /api/logins { k, auth, op: 'touch', sid, box }   "I'm logged in here" -> { logins } or { out: true }
//   POST /api/logins { k, auth, op: 'out', sid }          log that browser out
//   POST /api/logins { k, auth, op: 'others', sid }       log out every browser except this one
//
// `k` and `auth` come from the user's device key, as for the backup: without them nobody can list or
// log out anything. The device's name is encrypted on the device (`box`), so this store sees only
// opaque ids and when each was last here. No IP address or place is stored.
//
// Logging out leaves a mark (x/<k>/<sid>). A browser that finds its own mark wipes Drop from itself.
// Deleting or replacing the backup marks them all (x/<k>/all, written by vault.mjs).

import { getStore } from '@netlify/blobs';
import { createHash, timingSafeEqual } from 'node:crypto';

const K = /^[A-Za-z0-9_-]{22}$/;
const AUTH = /^[A-Za-z0-9_-]{43}$/;
const SID = /^[A-Za-z0-9_-]{16}$/;
const B64 = /^[A-Za-z0-9_-]+$/;
const MAX = 50; // logins kept per user; past that the ones not seen for longest drop off the list
const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});
const sha = s => createHash('sha256').update('pr-drop-vault|' + s).digest('hex');
const same = (x, y) => { const a = Buffer.from(String(x || '')), b = Buffer.from(String(y || '')); return a.length === b.length && timingSafeEqual(a, b); };
const isBox = b => b && typeof b.n === 'string' && B64.test(b.n) && b.n.length < 40 && typeof b.c === 'string' && B64.test(b.c) && b.c.length < 1000;
const last = key => key.slice(key.lastIndexOf('/') + 1);

export default async req => {
  if (req.method !== 'POST') return json({ ok: false }, 405);
  let body;
  try { body = await req.json(); } catch { return json({ ok: false }, 400); }
  const { k, auth, op, sid, box } = body || {};
  if (!K.test(k || '') || !AUTH.test(auth || '') || !SID.test(sid || '')) return json({ ok: false }, 400);
  const store = getStore({ name: 'drop-vault', consistency: 'strong' });

  // Storage errors are not caught here on purpose: they must end as a 500, never as "logged out"
  const user = await store.get('v/' + k, { type: 'json' });
  if (!user) {
    const all = await store.get(`x/${k}/all`, { type: 'json' });
    return all && same(all.auth, sha(auth)) ? json({ ok: true, out: true }) : json({ ok: false }, 404);
  }
  if (!same(user.auth, sha(auth))) return json({ ok: false }, 403);

  const rec = id => `s/${k}/${id}`, mark = id => `x/${k}/${id}`;
  const end = async id => { await store.setJSON(mark(id), { at: Date.now() }); await store.delete(rec(id)); };
  const ids = async () => (await store.list({ prefix: `s/${k}/` })).blobs.map(b => last(b.key));

  if (op === 'out') { await end(sid); return json({ ok: true }); }
  if (op === 'others') { await Promise.all((await ids()).filter(id => id !== sid).map(end)); return json({ ok: true }); }
  if (op !== 'touch' || !isBox(box)) return json({ ok: false }, 400);

  if (await store.get(mark(sid), { type: 'json' })) return json({ ok: true, out: true });
  await store.setJSON(rec(sid), { n: box.n, c: box.c, seen: Date.now() });
  const gone = new Set((await store.list({ prefix: `x/${k}/` })).blobs.map(b => last(b.key)));
  const all = (await Promise.all((await ids()).filter(id => !gone.has(id)).map(async id => {
    const r = await store.get(rec(id), { type: 'json' });
    return r && { sid: id, box: { n: r.n, c: r.c }, seen: r.seen };
  }))).filter(Boolean).sort((a, b) => b.seen - a.seen);
  await Promise.all(all.slice(MAX).map(l => store.delete(rec(l.sid))));
  return json({ ok: true, now: Date.now(), logins: all.slice(0, MAX) });
};

export const config = { path: '/api/logins' };
