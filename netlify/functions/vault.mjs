// Drop vault: the encrypted backup of a Drop user (their key pair, name, friends and groups), so the
// same user comes back in any browser with their device key. Stored with Netlify Blobs.
//
//   GET  /api/vault?k=<lookup>                     -> { vault } or 404
//   POST /api/vault { k, auth, vault }              keep (replace) the backup
//   POST /api/vault { k, auth, del: true }          delete it, and log out every browser that used it
//
// The device key never reaches this function. The phone derives three things from it: `k` (where
// the backup lives), `auth` (the secret that allows changing it) and the encryption key (which never
// leaves the phone). So this store holds only scrambled bytes: it can't read the backup, and someone
// who learns `k` can fetch the scrambled bytes but can't replace or delete them without `auth`.

import { getStore } from '@netlify/blobs';
import { createHash, timingSafeEqual } from 'node:crypto';

const K = /^[A-Za-z0-9_-]{22}$/;
const AUTH = /^[A-Za-z0-9_-]{43}$/;
const B64 = /^[A-Za-z0-9_-]+$/;
const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});
const sha = s => createHash('sha256').update('pr-drop-vault|' + s).digest('hex');
const box = (b, max) => b && typeof b.n === 'string' && B64.test(b.n) && b.n.length < 40 && typeof b.c === 'string' && B64.test(b.c) && b.c.length < max;

export default async req => {
  const store = getStore({ name: 'drop-vault', consistency: 'strong' });
  if (req.method === 'GET') {
    const k = new URL(req.url).searchParams.get('k') || '';
    if (!K.test(k)) return json({ vault: null }, 400);
    const rec = await store.get('v/' + k, { type: 'json' });
    if (!rec) return json({ vault: null }, 404);
    return json({ vault: rec.vault });
  }
  if (req.method === 'POST') {
    let body;
    try { body = await req.json(); } catch { return json({ ok: false }, 400); }
    const { k, auth, vault, del } = body || {};
    if (!K.test(k || '') || !AUTH.test(auth || '')) return json({ ok: false }, 400);
    const rec = await store.get('v/' + k, { type: 'json' });
    if (rec) { // only whoever made it may change it
      const a = Buffer.from(sha(auth)), b = Buffer.from(String(rec.auth || ''));
      if (a.length !== b.length || !timingSafeEqual(a, b)) return json({ ok: false }, 403);
    }
    if (del) {
      if (rec) {
        await store.setJSON(`x/${k}/all`, { auth: rec.auth, at: Date.now() }); // see logins.mjs
        await store.delete('v/' + k);
        const { blobs } = await store.list({ prefix: `s/${k}/` });
        await Promise.all(blobs.map(b => store.delete(b.key)));
      }
      return json({ ok: true });
    }
    // Deleted or replaced: a browser still logged in must not bring the old backup back
    if (!rec && await store.get(`x/${k}/all`, { type: 'json' })) return json({ ok: false, gone: true }, 410);
    const ok = vault && vault.v === 1 && box(vault.priv, 2000) && box(vault.data, 400000);
    if (!ok) return json({ ok: false }, 400);
    await store.setJSON('v/' + k, { auth: rec ? rec.auth : sha(auth), vault: { v: 1, priv: vault.priv, data: vault.data, at: Date.now() } });
    return json({ ok: true });
  }
  return json({ ok: false }, 405);
};

export const config = { path: '/api/vault' };
