// Drop inbox ("send and forget"): files left for a friend whose Drop is closed, so the sender can
// go offline. Stored with Netlify Blobs, as ciphertext only, until the friend collects them or for
// 7 days at most.
//
//   PUT  /api/inbox?op=part&did=&fi=&p=   (body: encrypted pieces)   upload one part
//   POST /api/inbox?op=commit  { did, meta }                          the delivery is complete
//   POST /api/inbox?op=list    { boxes: [secret, ...] }              complete deliveries in these boxes
//   GET  /api/inbox?op=part&did=&fi=&p=                               download one part
//   POST /api/inbox?op=del     { did }                                delete a delivery (collected / taken back)
//
// Every call except list names its box with the header `x-drop-box: <secret>`. The secret is derived
// on both phones from the key only those two share (one box per sender → recipient), so nobody else
// can find, read, add to or delete a box. This function stores data under a hash of the secret, never
// the secret itself. File names, sizes per file and contents are all encrypted on the sender's phone
// (AES-256-GCM, per-delivery key); this store sees only scrambled bytes, opaque ids and byte counts.

import { getStore } from '@netlify/blobs';
import { createHash } from 'node:crypto';

export const LIFE = 7 * 24 * 60 * 60 * 1000;      // deleted after 7 days, collected or not
export const MAX_PART = 4 * 1024 * 1024;           // one upload/download (functions take ~6 MB at most)
export const MAX_DELIVERY = 1024 * 1024 * 1024;    // 1 GB per delivery
export const MAX_BOX = 2 * 1024 * 1024 * 1024;     // 2 GB waiting from one sender for one recipient
export const MAX_PENDING = 20;                     // deliveries waiting in one box
const MAX_META = 4 * 1024 * 1024;

const SECRET = /^[A-Za-z0-9_-]{43}$/;
const DID = /^[A-Za-z0-9_-]{16}$/;
const B64 = /^[A-Za-z0-9_-]+$/;
const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});
const boxOf = secret => createHash('sha256').update('pr-drop-inbox|' + secret).digest('base64url').slice(0, 32);
const int = (s, max) => (/^\d{1,9}$/.test(s || '') && +s <= max ? +s : -1);

const open = () => getStore({ name: 'drop-inbox', consistency: 'strong' });
const recKey = (box, did) => `m/${box}/${did}`;
const partKey = (box, did, fi, p) => `p/${box}/${did}/${fi}.${p}`;

async function dropDelivery(store, box, did) {
  const { blobs } = await store.list({ prefix: `p/${box}/${did}/` });
  await Promise.all(blobs.map(b => store.delete(b.key).catch(() => {})));
  await store.delete(recKey(box, did)).catch(() => {});
}
// The deliveries in one box, with anything past 7 days deleted on the way
async function boxRecords(store, box) {
  const { blobs } = await store.list({ prefix: `m/${box}/` });
  const out = [];
  for (const b of blobs) {
    const did = b.key.slice(b.key.lastIndexOf('/') + 1);
    const rec = await store.get(b.key, { type: 'json' }).catch(() => null);
    if (!rec || Date.now() - (rec.at || 0) > LIFE) { await dropDelivery(store, box, did); continue; }
    out.push({ did, rec });
  }
  return out;
}
// Everything past 7 days, in every box (the daily sweep, inbox-sweep.mjs)
export async function sweep(store = open()) {
  const { blobs } = await store.list({ prefix: 'm/' });
  let n = 0;
  for (const b of blobs) {
    const [, box, did] = b.key.split('/');
    const rec = await store.get(b.key, { type: 'json' }).catch(() => null);
    if (!rec || Date.now() - (rec.at || 0) > LIFE) { await dropDelivery(store, box, did); n++; }
  }
  // parts whose delivery record is gone (an upload cut off before its record was written)
  const { blobs: parts } = await store.list({ prefix: 'p/' });
  const live = new Set(blobs.map(b => b.key.slice(2)));
  for (const p of parts) {
    const [, box, did] = p.key.split('/');
    if (!live.has(`${box}/${did}`) && !(await store.get(recKey(box, did)).catch(() => null))) await store.delete(p.key).catch(() => {});
  }
  return n;
}

export default async req => {
  const url = new URL(req.url), q = url.searchParams, op = q.get('op') || '';
  const store = open();

  if (op === 'list' && req.method === 'POST') {
    let body;
    try { body = await req.json(); } catch { return json({ items: [] }, 400); }
    const boxes = Array.isArray(body && body.boxes) ? body.boxes.slice(0, 500) : [];
    const items = [];
    for (let i = 0; i < boxes.length; i++) {
      if (!SECRET.test(boxes[i] || '')) continue;
      for (const { did, rec } of await boxRecords(store, boxOf(boxes[i]))) {
        if (rec.done) items.push({ b: i, did, at: rec.at, size: rec.size, meta: rec.meta });
      }
    }
    return json({ items });
  }

  const secret = req.headers.get('x-drop-box') || '';
  if (!SECRET.test(secret)) return json({ ok: false }, 403);
  const box = boxOf(secret);

  if (op === 'part') {
    const did = q.get('did') || '', fi = int(q.get('fi'), 4999), p = int(q.get('p'), 999999);
    if (!DID.test(did) || fi < 0 || p < 0) return json({ ok: false }, 400);
    const rec = await store.get(recKey(box, did), { type: 'json' }).catch(() => null);
    if (rec && Date.now() - (rec.at || 0) > LIFE) { await dropDelivery(store, box, did); return json({ ok: false, gone: true }, 404); }

    if (req.method === 'GET') {
      if (!rec || !rec.done) return json({ ok: false, gone: true }, 404);
      const data = await store.get(partKey(box, did, fi, p), { type: 'arrayBuffer' }).catch(() => null);
      if (!data) return json({ ok: false, gone: true }, 404);
      return new Response(data, { headers: { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' } });
    }
    if (req.method === 'PUT') {
      if (rec && rec.done) return json({ ok: false, err: 'already complete' }, 409);
      const len = Number(req.headers.get('content-length') || 0);
      if (len > MAX_PART) return json({ ok: false, err: 'part too big' }, 413);
      const data = await req.arrayBuffer();
      if (!data.byteLength || data.byteLength > MAX_PART) return json({ ok: false, err: 'part too big' }, 413);
      let r = rec;
      if (!r) { // a new delivery: is there room in this box?
        const others = await boxRecords(store, box);
        if (others.length >= MAX_PENDING) return json({ ok: false, err: 'too many waiting', full: true }, 507);
        const used = others.reduce((a, o) => a + (o.rec.size || 0), 0);
        r = { at: Date.now(), done: false, size: 0, room: Math.max(0, Math.min(MAX_DELIVERY, MAX_BOX - used)), parts: {} };
      }
      const k = `${fi}.${p}`, size = r.size - (r.parts[k] || 0) + data.byteLength; // the same part again replaces it
      if (size > r.room) return json({ ok: false, err: 'too big', full: true }, 507);
      await store.set(partKey(box, did, fi, p), data);
      r.parts[k] = data.byteLength; r.size = size;
      await store.setJSON(recKey(box, did), r);
      return json({ ok: true, size });
    }
    return json({ ok: false }, 405);
  }

  if (req.method !== 'POST') return json({ ok: false }, 405);
  let body;
  try { body = await req.json(); } catch { return json({ ok: false }, 400); }
  const did = (body && body.did) || '';
  if (!DID.test(did)) return json({ ok: false }, 400);

  if (op === 'commit') {
    const m = body.meta;
    if (!m || typeof m.n !== 'string' || !B64.test(m.n) || m.n.length > 40 || typeof m.c !== 'string' || !B64.test(m.c) || m.c.length > MAX_META) return json({ ok: false }, 400);
    const rec = await store.get(recKey(box, did), { type: 'json' }).catch(() => null);
    if (!rec || Date.now() - (rec.at || 0) > LIFE) return json({ ok: false, gone: true }, 404);
    rec.done = true; rec.meta = { n: m.n, c: m.c };
    await store.setJSON(recKey(box, did), rec);
    return json({ ok: true, size: rec.size });
  }
  if (op === 'del') {
    await dropDelivery(store, box, did);
    return json({ ok: true });
  }
  return json({ ok: false }, 400);
};

export const config = { path: '/api/inbox' };
