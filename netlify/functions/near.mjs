// Drop "nearby": which room this phone's network is in.
//
//   GET /api/near -> { room }
//
// Phones on the same Wi-Fi (or the same Personal Hotspot) reach the internet from the same public
// address. The room is a keyed hash of that address (HMAC-SHA256 with NEAR_SECRET, a random key
// kept in the site settings), so the address itself never leaves this function, and nobody can
// work out the room of another network. For IPv6 the network part (/64) is used, because each
// phone on a network has its own IPv6 address. Nothing is stored or logged.

import { createHmac } from 'node:crypto';

const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});

function network(ip) {
  if (!ip) return '';
  ip = String(ip).trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7); // IPv4 written as IPv6
  if (ip.includes(':')) { // IPv6: keep the first four groups (the /64 network)
    const full = ip.includes('::')
      ? (() => { const [a, b] = ip.split('::'); const A = a ? a.split(':') : [], B = b ? b.split(':') : []; return [...A, ...Array(8 - A.length - B.length).fill('0'), ...B]; })()
      : ip.split(':');
    return 'v6:' + full.slice(0, 4).map(g => parseInt(g || '0', 16).toString(16)).join(':');
  }
  return 'v4:' + ip;
}

export default async (req, context) => {
  const secret = process.env.NEAR_SECRET;
  if (!secret) return json({ room: null, err: 'Nearby is not set up on this site yet.' }, 503);
  const net = network((context && context.ip) || req.headers.get('x-nf-client-connection-ip') || '');
  if (!net) return json({ room: null }, 400);
  const room = createHmac('sha256', secret).update('pr-drop-near|' + net).digest('hex').slice(0, 32);
  return json({ room });
};

export const config = { path: '/api/near' };
