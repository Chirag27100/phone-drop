// Drop mailbox: where a phone leaves its notification (push) address for each friend, so the
// friend gets it even if their Drop was closed at the time. Stored with Netlify Blobs.
//
//   POST /api/mailbox  { to, from, env }  keep (replace) the note from `from` to `to`
//        { …, slot: 'loc' }           a separate note, for the Drop app's location service (so it
//                                     never overwrites the one above)
//   GET  /api/mailbox?to=<id>             the notes waiting for `to`
//
// Each note is encrypted with the key only those two phones share (AES-GCM, from their ECDH
// key pair), so this store holds scrambled bytes and two opaque ids: it can't read the address,
// and a forged or altered note is simply ignored by the phone that collects it.

import { getStore } from '@netlify/blobs';

const ID = /^[A-Za-z0-9_-]{16}$/;
const B64 = /^[A-Za-z0-9_-]+$/;
const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});

export default async req => {
  const store = getStore('drop-mailbox');
  if (req.method === 'GET') {
    const to = new URL(req.url).searchParams.get('to') || '';
    if (!ID.test(to)) return json({ items: [] }, 400);
    const { blobs } = await store.list({ prefix: to + '/' });
    const items = (await Promise.all(blobs.slice(0, 200).map(b => store.get(b.key, { type: 'json' }).catch(() => null)))).filter(Boolean);
    return json({ items });
  }
  if (req.method === 'POST') {
    let body;
    try { body = await req.json(); } catch { return json({ ok: false }, 400); }
    const { to, from, env, slot } = body || {};
    const ok = ID.test(to || '') && ID.test(from || '') && (slot === undefined || slot === 'loc') && env && env.v === 1 && env.f === from
      && typeof env.n === 'string' && B64.test(env.n) && env.n.length < 40
      && typeof env.c === 'string' && B64.test(env.c) && env.c.length < 3000;
    if (!ok) return json({ ok: false }, 400);
    await store.setJSON(`${to}/${from}${slot ? '.loc' : ''}`, { v: 1, f: from, n: env.n, c: env.c, ...(slot ? { s: 'loc' } : {}) });
    return json({ ok: true });
  }
  return json({ ok: false }, 405);
};

export const config = { path: '/api/mailbox' };
