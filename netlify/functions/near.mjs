// Drop "nearby": which room this phone's network is in.
//
//   GET  /api/near                  -> { room, rooms }
//   POST /api/near { v4?, v6? }     -> { room, rooms }
//
// A phone can reach this site over IPv4 while the phone next to it uses IPv6, which would put them
// in different rooms. So the phone may also tell us both of its addresses (it looks them up itself)
// and gets one room per address; phones that share either address meet. Telling us an address that
// isn't yours only lets you into that room: every send there still needs the receiver to accept.
//
// Phones on the same Wi-Fi (or the same Personal Hotspot) reach the internet from the same public
// address. The room is a keyed hash of that address (HMAC-SHA256 with NEAR_SECRET, a random key
// kept in the site settings), so the address itself never leaves this function, and nobody can
// work out the room of another network. For IPv6 the network part (/64) is used, because each
// phone on a network has its own IPv6 address. Nothing is stored or logged.

import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';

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

const roomOf = net => createHmac('sha256', process.env.NEAR_SECRET).update('pr-drop-near|' + net).digest('hex').slice(0, 32);

export default async (req, context) => {
  if (!process.env.NEAR_SECRET) return json({ room: null, rooms: [], err: 'Nearby is not set up on this site yet.' }, 503);
  const seen = network((context && context.ip) || req.headers.get('x-nf-client-connection-ip') || '');
  const nets = seen ? [seen] : [];
  if (req.method === 'POST') {
    let b = {}; try { b = await req.json(); } catch (e) { /* no body */ }
    if (typeof b.v4 === 'string' && isIP(b.v4) === 4) nets.push(network(b.v4));
    if (typeof b.v6 === 'string' && isIP(b.v6) === 6) nets.push(network(b.v6));
  }
  const rooms = [...new Set(nets.filter(Boolean).map(roomOf))];
  if (!rooms.length) return json({ room: null, rooms: [] }, 400);
  return json({ room: rooms[0], rooms });
};

export const config = { path: '/api/near' };
