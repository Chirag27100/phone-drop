# Drop

Send full-quality photos, videos and files between any iPhone, Android phone or laptop: phone to phone,
end-to-end encrypted. A web app (install it to the Home Screen / as an app); no server stores your files, except
encrypted copies you choose to leave for a friend who is offline (see *Send and forget*).

## Using it
- **Add a friend once:** Add friend, then one of you shows the code and the other taps *Scan their code*. Or *Share a
  link instead*: it works once, for 24 hours, and you confirm before they're added. If a link opens in the browser
  instead of your Drop app, copy it and use *Paste* in Add a friend.
- **Find someone by Drop ID:** type their ID in Add a friend while you both have Drop open. The search is a live question
  over the relay that only their Drop can answer; nothing is saved. If their Drop is closed: *No user found*.
- **Send:** tap Send next to a friend and pick photos, videos or files (on a laptop also a whole folder, or drag files
  onto the page). On Android, *Share → Drop* from any app. They tap Accept.
- **Receive:** Save to Photos (iPhone), Save to Gallery (Android) or Download / Save to folder (laptop). Received files
  stay listed after a reload until you save and clear them.
- **Both devices need Drop open** during a transfer. With notifications on, a friend is pinged when you send and
  their Drop is closed, when a transfer pauses because one of you left Drop, and when you start sharing your location.
- **Send and forget:** if a friend isn't on Drop, tap *Send now* on the waiting transfer and close Drop. The files are
  uploaded encrypted to Drop's server; their Drop collects and checks them the next time it opens. Up to 1 GB per send.
- **Scan a document:** aim at the page; its edges are found on the phone and the photo is taken once it holds still.
  Keep turning pages, then *Done* makes one PDF.
- **Bell (top right):** what happened lately (files, asks, reactions, friends, shared locations, new logins, what's new in Drop), kept on this device only. Slide one
  off to delete it.
- **Fastest when together:** Personal Hotspot on one phone, the other joins it (no mobile data used).
- **Share my location:** swipe a friend (or open them), *Share my location*, and pick 15 minutes, 1 hour, 8 hours or *Until I stop*.
  Only that friend sees it (a live map that follows you, from a card on their Home), encrypted, until the time runs out or you tap Stop
  in the bar at the top. A web page can only send it while Drop is open on screen: when you leave, they see your last
  known location marked as paused. If their Drop is closed, the latest position waits in your encrypted mailbox note,
  cleared when sharing ends (or, if Drop was closed by then, the next time you open it). Map pictures come from OpenStreetMap,
  only while the live map is open: it sees the area viewed, not who is sharing.
- **The Android app (`mobile/android`, from `/app` on the site):** Drop itself, inside an app of its own: no Chrome needed.
  Transfers finish and your location keeps being shared with Drop closed, each with a notification; pings arrive through
  Android's push service. The location service gets one location-only key per share, never your identity. Changes to `web/`
  reach the app by themselves (bump `CACHE`). For a change in `mobile/android`: raise `appVersion` in `app/build.gradle` and
  push; once `mobile.yml` has tested, signed and published it, set the same number in `web/android.json` (with one line of `news` about it), and the apps out there
  offer the update. The signing key is in the repository's secrets, never in the code. `mobile/ios` is on hold.

## Security
Each device has its own ECDH P-256 key pair (the private key can't leave the browser). Only paired friends can reach
you; signalling over a public MQTT relay is encrypted per friend pair. Files go over a direct WebRTC link, each piece
is also encrypted with AES-256-GCM under a per-transfer key, and every file is checked with a SHA-256 chain. Friends
can compare a *safety code* to rule out an intercepted pairing. App lock: Face ID / fingerprint or a PIN.

*Send and forget* stores files on Drop's server (Netlify Blobs), encrypted on the sender's phone with a per-delivery
AES-256-GCM key derived from the pair's shared secret, with the same per-piece encryption and SHA-256 chain check as a
live transfer. The server holds only ciphertext, opaque ids and byte counts: it can't read the files or their names.
Only the two phones can find, read or delete a delivery (a secret both derive; the server keeps only its hash). Copies
are deleted as soon as the friend's Drop collects them, or after 7 days at most. Limits: 1 GB per send, 2 GB and 20
sends waiting from one person to another.

## Setup (Netlify)
Netlify publishes `web/`; `netlify/functions/` adds:
- `/api/ping` + `/api/mailbox`: notifications (push addresses are exchanged encrypted, via the mailbox).
  One-time keys: `node tools/setup-push.mjs`, then deploy.
- `/api/inbox` + `inbox-sweep` (daily): *Send and forget*, encrypted files waiting for an offline friend (Netlify
  Blobs store `drop-inbox`, nothing to set up).
- `/api/turn` (optional): a relay for networks that block direct links. `node tools/setup-turn.mjs` with a
  Cloudflare TURN key, then deploy.

## Files
| Path | What |
|---|---|
| `web/index.html`, `web/drop.js`, `web/drop.css` | The app |
| `web/store-worker.js` | Writes received files to the browser's private storage as they arrive |
| `web/sw.js` | Offline, install, notifications, streamed saving, Share → Drop |
| `netlify/functions/` | `ping.mjs` (push), `mailbox.mjs` (encrypted push-address exchange), `inbox.mjs` + `inbox-sweep.mjs` (send and forget), `turn.mjs` (relay credentials) |
| `tools/` | One-time key setup scripts |
| `tools/test-location.mjs` | Checks the share-my-location timing and message rules (`node tools/test-location.mjs`) |
