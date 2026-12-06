// Drop relay (TURN) credentials: GET /api/turn -> { iceServers: [...] }
//
// When two networks block direct links (some offices, some mobile carriers), WebRTC can send the
// data through a TURN relay. The data stays end-to-end encrypted (DTLS, plus Drop's own AES-GCM
// layer), so the relay only passes scrambled bytes along. Uses Cloudflare's TURN service:
// short-lived credentials (24 h) are made here, so the account's API token never reaches a page.
// Keys: TURN_KEY_ID / TURN_API_TOKEN, set once with tools/setup-turn.mjs. Without them this
// answers an empty list and Drop simply works without the relay.

const json = (obj, status = 200, maxAge = 0) => new Response(JSON.stringify(obj), {
  status, headers: { 'content-type': 'application/json', 'cache-control': maxAge ? `private, max-age=${maxAge}` : 'no-store' },
});

export default async req => {
  const id = process.env.TURN_KEY_ID, token = process.env.TURN_API_TOKEN;
  if (!id || !token) return json({ iceServers: [], relay: false });
  // Only for the site's own pages (browsers send this header; it stops casual use of the relay by others)
  const site = req.headers.get('sec-fetch-site');
  if (site && site !== 'same-origin') return json({ iceServers: [] }, 403);
  try {
    const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(id)}/credentials/generate`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ ttl: 86400 }),
    });
    if (!r.ok) { console.log('turn credentials failed', r.status); return json({ iceServers: [], relay: false, status: r.status }); }
    const o = await r.json();
    const list = (Array.isArray(o.iceServers) ? o.iceServers : [o.iceServers]).filter(s => s && s.urls);
    return json({ iceServers: list, relay: list.length > 0 }, 200, 3600);
  } catch (e) {
    console.log('turn credentials error', String(e && e.message || e).slice(0, 200));
    return json({ iceServers: [], relay: false });
  }
};

export const config = { path: '/api/turn' };
