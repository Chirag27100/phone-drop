// After a release: a notification to the devices that don't have the new version yet. Every 10
// minutes this looks at which version the site serves (the cache number in sw.js), and does nothing
// unless it's new. Netlify runs it on the published site only.

import { tell } from './updates.mjs';

export default async () => {
  const r = await fetch(`${process.env.URL}/sw.js`, { cache: 'no-store' });
  const m = r.ok && /phone-drop-v(\d+)/.exec(await r.text());
  const done = m ? await tell(Number(m[1])) : null;
  if (done) console.log('update notice: v' + m[1], JSON.stringify(done));
  return new Response(null, { status: 204 });
};

export const config = { schedule: '*/10 * * * *' };
