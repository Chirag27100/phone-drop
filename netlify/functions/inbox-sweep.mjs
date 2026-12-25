// Drop inbox clean-up: once a day, delete every delivery left on the server for more than 7 days
// (collected ones are deleted straight away by the phone that collects them; /api/inbox also deletes
// old ones whenever a box is used). Netlify runs this on the published site only.

import { sweep } from './inbox.mjs';

export default async () => {
  const n = await sweep();
  console.log('inbox sweep: deleted', n);
  return new Response(null, { status: 204 });
};

export const config = { schedule: '@daily' };
