# Drop

Send full-quality photos, videos and files between any iPhone, Android phone or laptop: phone to phone,
end-to-end encrypted. A web app (install it to the Home Screen / as an app); no server stores your files.

## Using it
- **Add a friend once:** Add friend, then one of you shows the code and the other taps *Scan their code*. Or *Share a
  link instead*: it works once, for 24 hours, and you confirm before they're added.
- **Send:** tap Send next to a friend and pick photos, videos or files (on a laptop also a whole folder, or drag files
  onto the page). On Android, *Share → Drop* from any app. They tap Accept.
- **Receive:** Save to Photos (iPhone), Save to Gallery (Android) or Download / Save to folder (laptop). Received files
  stay listed after a reload until you save and clear them.
- **Both devices need Drop open** during a transfer. With notifications on, a friend is pinged when you send and
  their Drop is closed, and when a transfer pauses because one of you left Drop.
- **Fastest when together:** Personal Hotspot on one phone, the other joins it (no mobile data used).
- **Share my location:** swipe a friend (or open them), *Share my location*, and pick 15 minutes, 1 hour or 8 hours.
  Only that friend sees it (an *Open in Maps* card on their Home), encrypted, until the time runs out or you tap Stop
  in the bar at the top. A web page can only send it while Drop is open on screen: when you leave, they see your last
  known location marked as paused. If their Drop is closed, the latest position waits in your encrypted mailbox note,
  cleared when sharing ends (or, if Drop was closed by then, the next time you open it). No map is loaded inside Drop.

## Security
Each device has its own ECDH P-256 key pair (the private key can't leave the browser). Only paired friends can reach
you; signalling over a public MQTT relay is encrypted per friend pair. Files go over a direct WebRTC link, each piece
is also encrypted with AES-256-GCM under a per-transfer key, and every file is checked with a SHA-256 chain. Friends
can compare a *safety code* to rule out an intercepted pairing. App lock: Face ID / fingerprint or a PIN.

## Setup (Netlify)
Netlify publishes `web/`; `netlify/functions/` adds:
- `/api/ping` + `/api/mailbox`: notifications (push addresses are exchanged encrypted, via the mailbox).
  One-time keys: `node tools/setup-push.mjs`, then deploy.
- `/api/turn` (optional): a relay for networks that block direct links. `node tools/setup-turn.mjs` with a
  Cloudflare TURN key, then deploy.

## Files
| Path | What |
|---|---|
| `web/index.html`, `web/drop.js`, `web/drop.css` | The app |
| `web/store-worker.js` | Writes received files to the browser's private storage as they arrive |
| `web/sw.js` | Offline, install, notifications, streamed saving, Share → Drop |
| `netlify/functions/` | `ping.mjs` (push), `mailbox.mjs` (encrypted push-address exchange), `turn.mjs` (relay credentials) |
| `tools/` | One-time key setup scripts |
| `tools/test-location.mjs` | Checks the share-my-location timing and message rules (`node tools/test-location.mjs`) |
