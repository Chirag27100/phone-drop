// One-time setup for Drop's relay (TURN), so transfers also work between networks that block
// direct links. Uses Cloudflare's TURN service:
//
//   1. Sign in at https://dash.cloudflare.com (a free account works).
//   2. Open Realtime -> TURN Server -> Create, give it a name.
//   3. Copy the "Turn Token ID" and the "API Token" it shows.
//   4. Run, in this folder:   node tools/setup-turn.mjs
//      and paste the two values when asked. They go straight into the Netlify site's settings
//      (TURN_KEY_ID / TURN_API_TOKEN) with the Netlify CLI; nothing is written to disk.
//   5. Deploy (push to main) so the function picks them up.

import { execFileSync } from 'node:child_process';
import readline from 'node:readline/promises';

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const id = (await rl.question('Cloudflare Turn Token ID: ')).trim();
const token = (await rl.question('Cloudflare API Token: ')).trim();
rl.close();
if (!/^[A-Za-z0-9_-]{8,}$/.test(id) || token.length < 20) {
  console.error('Those don’t look right. Copy them again from Cloudflare (Realtime -> TURN Server).');
  process.exit(1);
}
const set = (name, value) => execFileSync('netlify', ['env:set', name, value],
  { stdio: ['ignore', 'ignore', 'inherit'], shell: process.platform === 'win32' });
try {
  set('TURN_KEY_ID', id);
  set('TURN_API_TOKEN', token);
} catch (e) {
  console.error('\nCould not save them. Check that the Netlify CLI is logged in (netlify status) and linked to the site.');
  process.exit(1);
}
console.log('Relay set up on Netlify. Deploy (push to main) to switch it on.');
