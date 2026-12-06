// One-time setup for Drop's notifications ("Chirag wants to send you files").
//
// Makes the push key pair (VAPID) and stores both halves as environment variables of the Netlify
// site this folder is linked to, using the Netlify CLI you're logged in with. The private half is
// never printed or written to disk. Run it once:
//
//     node tools/setup-push.mjs
//
// Then deploy (push to main). Running it again makes new keys: every phone that turned on
// notifications must turn them on again (Drop does this by itself the next time it opens).

import { generateKeyPairSync } from 'node:crypto';
import { execFileSync } from 'node:child_process';

const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const jwk = privateKey.export({ format: 'jwk' });
const pub = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]).toString('base64url');

const set = (name, value) => execFileSync('netlify', ['env:set', name, value],
  { stdio: ['ignore', 'ignore', 'inherit'], shell: process.platform === 'win32' });

try {
  set('VAPID_PUBLIC_KEY', pub);
  set('VAPID_PRIVATE_KEY', jwk.d);
} catch (e) {
  console.error('\nCould not save the keys. Check that the Netlify CLI is logged in (netlify status) and linked to the site.');
  process.exit(1);
}
console.log('Notifications are set up on Netlify.');
console.log('Public key:', pub);
console.log('Next: deploy (push to main) so the function picks the keys up.');
