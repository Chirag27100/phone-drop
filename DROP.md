# Drop: the complete book

How Drop was made, how it changed, how it works inside, what it believes in, and where it can go next.

| | |
|---|---|
| **What it is** | A web app that sends photos, videos and files from phone to phone, encrypted, in full quality |
| **Live at** | drop.houseofchirag.com |
| **Written as of** | 26 December 2026, cache version v37 |
| **Age** | 20 days in its own repo (first commit 6 December 2026), 48 commits |
| **Size** | `drop.js` 5,965 lines, `index.html` 757, `drop.css` 768, plus 8 small server functions |
| **Build step** | None. The files in `web/` are exactly what the browser runs |

**Where the facts come from.** The history comes from the git log, the architecture from the source code, and the
preferences from what the owner asked for while Drop was being built. Where something is an interpretation, it says so.

## Contents

1. [What Drop is](#1-what-drop-is)
2. [The ideology](#2-the-ideology)
3. [The owner's preferences](#3-the-owners-preferences)
4. [The story, from scratch](#4-the-story-from-scratch)
5. [How updates are made and shipped](#5-how-updates-are-made-and-shipped)
6. [Architecture](#6-architecture)
7. [Identity, friends and encryption](#7-identity-friends-and-encryption)
8. [How a file travels](#8-how-a-file-travels)
9. [Every feature, and how it works](#9-every-feature-and-how-it-works)
10. [The server functions](#10-the-server-functions)
11. [What is stored where](#11-what-is-stored-where)
12. [Security: what protects you, and what doesn't](#12-security-what-protects-you-and-what-doesnt)
13. [What each phone can and can't do](#13-what-each-phone-can-and-cant-do)
14. [Testing](#14-testing)
15. [Known problems and unfinished work](#15-known-problems-and-unfinished-work)
16. [What can be added next](#16-what-can-be-added-next)
17. [Reference: maps, limits and glossary](#17-reference-maps-limits-and-glossary)

---

## 1. What Drop is

Sending a photo through most chat apps makes it smaller and blurrier. AirDrop keeps the quality, but only between Apple
devices that are close together. Email has size limits. Cloud links mean uploading everything to somebody's server.

Drop does one job: **move the original file from one device to another, privately.**

- It works between iPhones, Android phones and laptops, next to each other or in different countries.
- The receiver gets the same bytes that left the sender. Nothing is compressed or converted by Drop.
- Files normally go straight between the two devices. No server keeps them.
- The one exception is a choice: *Send now* leaves an encrypted copy on Drop's server for a friend who is away. The
  server can't read it.
- There are no accounts, emails, phone numbers or passwords. You are a key made on your own device.
- It's a web page that installs like an app, so there is no app store.

---

## 2. The ideology

These are the ideas that keep showing up in the decisions behind Drop. The headings are an interpretation, but each one
is backed by things that were actually built.

### 2.1 The original, or nothing
Quality is never traded away. When speed-ups were proposed, the condition was that security and quality stay the same.
So the speed came from sending smarter, not from sending less. Drop even reads the first bytes of each file to show
what it really is ("HEIC photo", "HEVC video"), so you can see that an original arrived rather than a converted copy.

### 2.2 The server should know as little as possible
Every server function was designed around the question "what is the least this needs to see?". Backups, waiting files,
mailbox notes and login names reach the server already encrypted. Notifications carry an id and a number, not a name.

### 2.3 Nobody should have to look after a key
The first backup design gave people a written key to keep. The response was that saving keys is a headache, followed by
the question that shaped the answer: *what would Steve Jobs do?* The result was a passkey. Set up is a name and
Face ID. Coming back is one tap. The written key is still there, but only as a fallback.

### 2.4 One person, one Drop
Opening Drop in another browser used to create a new, empty user. That was treated as a serious fault, because losing
your friends means losing the app. A person should be the same person everywhere, see everywhere they are logged in,
and be able to end any of those logins.

### 2.5 Nothing happens to you without your yes
Strangers on the same Wi-Fi always have to ask. Friend requests need accepting. Shared links need confirming, in case
they were forwarded. Location can only be started by the person sharing it, always ends by itself, and always shows a
Stop bar. Only people you deliberately trusted (favourites, your own devices, someone answering your request) skip the
Accept tap.

### 2.6 Say it honestly
If something is paused, Drop says "paused". If a friend can't be notified, it says why. If a web page can't do
something, the text admits it. The logins page tells you that a stolen phone which never comes online can't be wiped.

### 2.7 Calm design
Quiet colours, one violet, few things on screen. Home opens with one friends list, a Send next to each name; nothing is shown twice. Purple
is only for what you press, and always a deep, dark one: the owner finds bright purple hard on the eyes (v48, v49). Avatars are drop-shaped, headings are in normal
sentences, and nothing may cover anything else, down to a phone 320 px wide. Features were removed as readily as added:
statistics tiles and a duplicate Add friend button were built, then taken out.

### 2.8 It should still be there when things go wrong
The owner asked repeatedly how Drop could work without internet, during blackouts and in emergencies, including radio
and private relay ideas. Drop can't do that today. It is still part of the vision, and
[section 16.5](#165-offline-and-emergency-use) says honestly what is possible.

---

## 3. The owner's preferences

A working guide for anyone, human or AI, who continues this project.

### Product
| Preference | What it means in practice |
|---|---|
| Full quality always | Never recompress. If a feature needs a smaller copy, make it a separate, clearly labelled choice |
| Security is not negotiable | Speed or convenience must not weaken encryption |
| No keys to save | Use passkeys, Face ID, fingerprints and QR codes. Written codes are a last resort |
| Never lose the user's data | Identity and friends must survive a new browser, a reload and a restart |
| Works both ways | If A can see B, B must see A. One-sided links are bugs |
| Prompts only when they matter | "Turn on notifications" appears only while notifications are off |
| What you saw is what you send | Photos and selfies should not come out reversed compared with the preview |
| Easy to find | Important things belong on Home or in Settings, not hidden |
| The iPhone share sheet matters | Drop should be reachable from wherever the photo already is |

### Design
- Calm, clean and centred, on phones and laptops.
- **Fit the real screen of every device, every time.** No blank strip, nothing cut off, nothing sideways. The owner asked
  for this as a standing rule; [section 5.6](#56-fitting-every-screen) says how to check it before each release.
- Nothing is shown twice, and no bright purple.
- Short, friendly, plain-English text. No technical words in the app.
- Rounded cards, line icons, light and dark themes.
- Movement that follows the finger: swipe between tabs, swipe a row for actions, drag a sheet down to close it.

### Way of working
- Build first, then **wait for "Commit and push"**. Each release has been approved separately.
- Fix the real cause, and say plainly what was and wasn't tested.
- Suggest improvements without being asked, in order of importance.
- Big features can be built in parallel, but each one should be easy to trace if it breaks.
- When something can't be done, explain why and offer the closest thing that can.

---

## 4. The story, from scratch

### 4.1 Before the repo
Drop began as a page inside another project, **Phone Remote**, which controls a laptop from a phone. That caused a
problem: on a laptop, Chrome treated Drop's address as part of the installed Remote app, so Drop couldn't be installed
separately. The fix was to give Drop its own repo and its own site. A leftover from that time still exists: the first
comment in `store-worker.js` says "Phone Remote Drop".

### 4.2 Growth at a glance

| Date | Milestone | `drop.js` lines | Cache |
|---|---|---:|---|
| 6 Dec | Own repo and site | 1,476 | v1 |
| 7 Dec | Favourites, queue, one-time links, nearby | 2,371 | v13 |
| 8 Dec | Scanner, groups, photo editor, resume after restart | 3,257 | v23 |
| 14 Dec | Passkey backup | 3,660 | v26 |
| 17 Dec | Send and forget | 4,059 | v28 |
| 25 Dec | Share my location | 4,453 | v32 |
| 26 Dec | Nearby batches, bell, logins, camera | 5,789 | v35 |
| 26 Dec | Live map, selfies saved as previewed | 5,965 | v37 |

### 4.3 Chapter one: a working app (6 December)
- **`73771aa` The first version.** It already had the core that is still there today: QR pairing, direct encrypted
  transfers, a check on every file, resuming, notifications, history, app lock, Android sharing, and folders and
  drag-and-drop on laptops.
- **`5972bca` The scanner opened underneath the Add friend box.** Browsers draw modal boxes above everything, camera
  included. The box now closes first.
- **`63a8154` Tabs and themes.** Friends, Transfers and History became tabs, with Auto, Light and Dark themes.
- **`2fed0de` The calm redesign.** This set the look until v47: neutral colours, one violet accent, a dock with a large Send
  button in the middle, sheets that slide up, and settings split into pages.
- **`0cb8e6b`, `2a554dc`** Laptop layout, QR styling, and swiping between tabs with the page following the finger.

### 4.4 Chapter two: more ways to send (7 December)
- **`80af88c` The viewer.** Look at received photos and videos before saving them.
- **`b629c4c` Five features in one update:** favourites, reactions, a queue for friends who are away, one-time links,
  and people nearby.
- **`4f5ed72` Nearby missed some phones.** One phone used IPv4 and the other IPv6 on the same Wi-Fi, so they landed in
  different rooms. Each phone now joins a room for each address.
- **Clean-up commits** removed duplicate buttons, statistics tiles and the last links to Phone Remote.

### 4.5 Chapter three: documents and groups (8 December)
- **`37a62aa` Transfers survive a restart.** The receiver writes down how far it got, and the sender keeps a copy.
- **`a160bac`, `9ad13cb` Scan documents into a PDF,** then share it with several people.
- **`c4e7e28` My devices, asking for files, groups, photo mark-up and password-locked PDFs.**
- **`0ce5335`** "Scan their code" had started opening the document scanner. It opens the friend scanner again.
- **`5199bef` Saved photos were missing from the Android Gallery.** They're now saved with their real type.

### 4.6 Chapter four: trust and identity (11 to 14 December)
- **`770bd00` QR codes and the friend scanner.** Codes became dark on white with stronger error correction. Links
  became shorter, so the codes have fewer dots. The scanner uses the phone's own reader as well as a built-in one. You
  can also send a friend request to someone nearby.
- **`f54ad81` One-way device links.** A phone could see the laptop but not the other way round, because the laptop had
  kept the phone as a temporary contact. Both sides now save the link, and scanning again repairs an old one.
- **`87a0d95` One user everywhere.** The encrypted backup and passkey arrived. Browsers built into other apps no longer
  create users that would be lost.

### 4.7 Chapter five: speed and reach (14 to 18 December)
- **`db270cd` Faster transfers.** In a simulated benchmark with slow (1 ms) file reads, throughput rose from 3.7 to
  56.7 MB/s. With instant reads it only went from 51.5 to 56.9 MB/s. So the gain comes from no longer waiting on
  storage. These are not real phone or Wi-Fi speeds.
- **`3043603` iPhone Shortcut.** Links and text can be handed to Drop through a Shortcut.
- **`53546b1` Send and forget.** Leave encrypted files for a friend who is away, then close Drop.
- **`c547816`, `1b7b317` The reversed photo problem.** There were two causes. The scanner could mirror a page when its
  corners were in the wrong order, which is fixed. Separately, front cameras show a mirrored preview but save the true
  image, so the photo editor got a Flip button.
- **`ec2f96a` The notification card** stopped appearing for people who already had notifications on.

### 4.8 Chapter six: parallel building (25 to 26 December)
Several features were built at the same time, each in its own session and branch, then merged:

- **`9ef6b6b` Share my location** for 15 minutes, 1 hour or 8 hours.
- **`9d98ce3`, `4eeac32` Send to everyone nearby,** with limits so a full classroom doesn't overload one phone.
- **`c452cde` Centred layout and the bell.**
- **`4eacb41` Where you're logged in,** with remote log out.
- **`9f89638` The camera:** live document scanning, a better code scanner, and photos and videos taken inside Drop.

- **`a026351` The live map** follows a friend who is sharing their location.
- **Selfies in Drop's camera** are saved the way the preview showed them.

**Drop's own camera was removed in v43.** Its photos came out reversed, then blank, and could close the whole app on some
phones by using up their memory. The phone's own camera app takes better photos, so people now send those from the gallery.
The document and code scanners stayed.

Two planned features, offline QR and view-once photos, were not built. Their branches contain no work.

---

## 5. How updates are made and shipped

### 5.1 The usual path
1. **Request.** Usually a screenshot or one sentence about what's wrong or wanted.
2. **Find the cause.** Read the code and history before changing anything.
3. **Change it.** Edit the files in `web/` or `netlify/functions/` directly.
4. **Test it.** Syntax checks, the test scripts in `tools/`, and simulations of the changed part. If the page changed,
   check that it [fits every screen](#56-fitting-every-screen).
5. **Raise the cache version** in `web/sw.js`, and `VERSION` in `web/drop.js` to the same number. This is what tells
   people there is an update ([9.6](#96-notifications-and-the-bell)). `node tools/test-update.mjs` fails if they differ.
6. **Wait for approval,** then commit with a message that explains why.
7. **Push to `main`.** Netlify publishes it automatically.
8. **Check the live site** serves the new version.

### 5.2 Why the cache version matters
`web/sw.js` contains a line like `const CACHE = 'phone-drop-v37'`. It names the copy of Drop kept on each device for
offline use. Changing it makes installed copies fetch a fresh set and delete the old one.

Drop's own code is fetched network-first, so an online user gets new code on the next load anyway. The version makes
the change clean and keeps the offline copy correct. **Every release should raise it by one.** If two branches raised it
to the same number, the merge must use a higher one. That happened on 26 December: two branches both used v33, so the
combined release became v34.

### 5.3 Staying compatible
Two friends may be running different versions, so changes must not break older ones:

- Old `#add=` friend links still work, although new ones use the shorter `#a=` form.
- The speed update changed how pieces are prepared, but not what goes over the connection.
- Unknown messages are ignored rather than causing errors.

### 5.4 Parallel branches
Each feature gets its own git worktree and branch. The rules that worked:

- Mark each feature's section clearly, and list where it hooks into other code. Look for "Hooks elsewhere" in `drop.js`.
- Put logic that needs no page in a marked block, so a Node script can test it.
- Merge one branch at a time, run every test on the combined code, then raise the cache version.
- Fetch `main` just before pushing. It may have moved.

### 5.5 Running and deploying
There is nothing to compile. `package.json` only lists libraries for the server functions (`@netlify/blobs` and
`web-push`). One-time setup:

| Setting | Made by | Needed for |
|---|---|---|
| `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY` | `node tools/setup-push.mjs` | Notifications |
| `NEAR_SECRET` | Set in Netlify (a random secret) | People nearby |
| `TURN_KEY_ID`, `TURN_API_TOKEN` | `node tools/setup-turn.mjs` | The relay for difficult networks |

### 5.6 Fitting every screen
Drop must fill the screen of whatever device it is on. Do this for **every** change to the page, not only when someone
reports a problem.

**The iPhone trap.** Opened from the home screen, an iPhone can tell a web app that its screen is shorter than it is, by
the height of the clock area (47 to 62 points). Everything fixed to the bottom then floats above a black strip. Safari
tabs, Android, laptops and test browsers never show it, so it is easy to miss (WebKit bugs 254868, 301994 and 313800).
Two things together deal with it:
- `web/drop.css` asks for the full height (`.ios-app`). Some iOS versions then stretch the app by themselves.
- `web/theme-boot.js` measures what is still missing, at each opening, turn and resize, and puts it in `--gap`.
  It is 0 on every other device, and becomes 0 by itself once Apple fixes the bug.

**The rules in `drop.css`:**
- Anything fixed to the bottom edge uses `bottom:calc(-1 * var(--gap))`, never `bottom:0` or `inset:0`.
- Anything as tall as the screen uses `var(--app-h)`, never `100vh` or `100dvh`.
- Leave room for the clock and the home bar with `env(safe-area-inset-top)` and `env(safe-area-inset-bottom)`.
- Text boxes are at least 16px, or an iPhone zooms in when one is tapped.

**The check before each release:**
1. Run `node tools/test-fit.mjs`. It fails if a rule above is broken, or if any iPhone size comes out short.
2. Look at every page and sheet at these sizes, in light and dark: 320, 360, 375, 390, 402, 412, 430 and 440 wide, a phone
   held sideways, a tablet (820 x 1180), and laptops (1280, 1366 and 1920 wide).
3. Look for blank strips, cut-off or overlapping things, sideways scrolling, and buttons under the home bar.
4. Ask for a look on a real iPhone, opened from the home screen. No test browser can stand in for that.

---

## 6. Architecture

### 6.1 The big picture

```mermaid
flowchart LR
  subgraph A[Your device]
    A1[Drop page]
    A2[(Private storage)]
  end
  subgraph B[Friend's device]
    B1[Drop page]
    B2[(Private storage)]
  end
  R{{Public MQTT relay<br/>small encrypted messages}}
  N[Netlify<br/>app files and functions]
  P[Apple, Google, Mozilla or<br/>Microsoft push service]

  A1 <-->|"who's here, offers, answers"| R
  R <--> B1
  A1 ==>|"files: direct, encrypted (WebRTC)"| B1
  A1 --- A2
  B1 --- B2
  A1 -.->|"backup, mailbox, waiting files (encrypted)"| N
  N -.-> B1
  N -->|ping| P
  P -->|notification| B1
```

There are three separate paths:

1. **The relay** carries small messages such as "I'm here" and "I'd like to send you 12 files". It never carries files.
2. **The direct link** (WebRTC) carries the files.
3. **The server functions** cover the times when one side is away: backup, mailbox, notifications and waiting files.

### 6.2 The files

| Path | Job |
|---|---|
| `web/index.html` | All screens, sheets and settings pages, hidden until needed |
| `web/drop.css` | The look, including light and dark colours |
| `web/drop.js` | The whole app, inside one closed function so nothing leaks out |
| `web/store-worker.js` | Writes arriving files to disk in the background |
| `web/sw.js` | Offline copy, installing, notifications, large downloads and Android sharing |
| `web/theme-boot.js` | Sets the theme before the first paint, and measures the real screen ([5.6](#56-fitting-every-screen)) |
| `web/manifest.webmanifest` | Name, icons and share target for the installed app |
| `web/vendor/` | Three libraries: MQTT, QR making and QR reading |
| `netlify/functions/` | The server functions |
| `netlify.toml` | Publishing, security headers and caching |
| `tools/` | Setup scripts and tests |

### 6.3 Why there is no framework
Everything is plain JavaScript, HTML and CSS. The benefits are a small download, no build to break, strict security
rules, and code in the browser that matches the repo exactly. The cost is that `drop.js` is now very large, and every
feature shares one space for names. Splitting it up is suggested in [section 16.6](#166-code-health).

### 6.4 A map of `drop.js`
Line numbers are from commit `f7c6885` and will move over time.

| From line | Section |
|---:|---|
| 1 | Settings, helpers, file-type detection |
| 95 | Storage on the device (IndexedDB) |
| 110 | Identity and friends |
| 145 | Backup, unlocked by a passkey |
| 311 | Where you're logged in |
| 419 | Keys shared with each friend |
| 440 | The relay and incoming messages |
| 637 | Adding friends with QR codes and links |
| 760 | Transfers: sending, receiving, resuming, saving |
| 1374 | Push notifications |
| 1482 | Drawing the page and transfer cards |
| 1918 | A friend's details and safety code |
| 1973 | Saving, clean-up and history |
| 2073 | Laptop features: folders, drag and drop |
| 2148 | App lock |
| 2221 | Icons, Home, gestures and sheets |
| 2498 | Reactions |
| 2542 | The queue for friends who are away |
| 2632 | Send and forget |
| 2951 | One-time links |
| 3017 | People nearby |
| 3127 | My devices |
| 3138 | Asking for files |
| 3215 | Groups |
| 3335 | Send to everyone nearby |
| 3691 | Photo editor |
| 3806 | Document scanner |
| 4021 | Camera, live scanning and code reading |
| 5207 | Starting up |
| 5311 | Share my location |
| 5675 | The bell |

### 6.5 What happens when Drop opens
1. Show the lock screen, if app lock is on.
2. Check the browser supports what Drop needs.
3. Load the identity, backup details and friends from the device.
4. If there's no user yet, show setup: enter a name, or tap *I already use Drop*. Inside another app's browser, ask
   the person to open Safari or Chrome instead.
5. Show Home and restore received files and unfinished transfers.
6. Connect to the relay and tell friends "I'm here".
7. Refresh notifications, upload the backup if needed, and check this login is still allowed.
8. Collect mailbox notes and any files left on the server.
9. Handle whatever opened Drop: a friend link, a one-time link, or something shared from another app.

---

## 7. Identity, friends and encryption

### 7.1 You are a key
On first use, the device makes an ECDH P-256 key pair: a private half and a public half.

- Your **id** is the first 16 characters of the SHA-256 hash of your public key.
- The working private key is stored so that not even Drop's own page can copy it out.
- The only other copy is the encrypted one in your backup.

### 7.2 Becoming friends
Pairing means exchanging public keys.

| Way | How it works | Safety |
|---|---|---|
| QR code on screen | They scan it and are added straight away | You are showing it to them. Valid for 10 minutes |
| Shared link | Works once, for 24 hours | You confirm, in case it was forwarded |
| Nearby request | They're on the same Wi-Fi | They accept after comparing the safety code |
| Link my other device | A code marked "mine" | Both sides save each other as own devices |

A friend link looks like `#a=key.token.expiry.mine.name`. Everything after `#` stays in the browser and is never sent
to the web server.

### 7.3 The shared secret
Each side combines its own private key with the friend's public key. Mathematically, both get the same secret without
ever sending it. From that secret, Drop makes separate keys for separate jobs using HKDF:

```mermaid
flowchart TD
  S[Your private key + friend's public key] --> E[ECDH shared secret]
  E --> H[HKDF]
  H --> M["Messages key<br/>pr-drop/signal/v1"]
  H --> F["A new key for every transfer<br/>pr-drop/file/v1"]
  H --> I["Send and forget keys<br/>pr-drop/inbox/..."]
  H --> X["Secret address of the inbox box"]
```

### 7.4 Messages
Each relay message is encrypted with AES-256-GCM and tied to its sender and receiver. Each one carries a time and a
random id. Drop ignores live messages more than 5 minutes old and any id it has already seen, so recorded messages
can't be replayed. Strangers are ignored unless they used your code or link, or are nearby.

### 7.5 Safety codes
A safety code is six groups of four digits, made from both public keys. If both screens show the same code, nobody sat
in the middle when you paired.

### 7.6 The backup
```mermaid
flowchart LR
  D[Device key<br/>20 random bytes] -->|kept inside| P[Passkey<br/>iCloud Keychain or<br/>Google Password Manager]
  D --> H[HKDF]
  H --> K["k: where the backup is"]
  H --> A["auth: permission to change it"]
  H --> E["encryption key:<br/>never leaves the device"]
  E --> V[(Encrypted backup<br/>keys, name, friends, groups)]
```

- The server holds only the scrambled backup and a hash of `auth`.
- *I already use Drop* asks for the passkey, works out the same three values, and brings back the **same** user.
- Saving a new passkey moves the backup to a new place and retires the old one.
- People who started before backups existed get a new key pair. Their friends' apps follow automatically.

### 7.7 Logins
The same user can be open in several browsers. Each one registers a random login id, with its name ("iPhone · Safari")
encrypted. Logging one out leaves a mark on the server. When that browser finds its own mark, it erases Drop from
itself. A tiny "check now" message over the relay makes this quick when Drop is open there.

A **login** and a **linked device** are different things:

| | Login | Linked device |
|---|---|---|
| Who it is | The same user in another browser | A separate Drop user marked as yours |
| Made with | Your passkey | *Link my other device* |
| Can send files to each other | No, they are the same user | Yes, without tapping Accept |
| Removed by | Log out | Remove friend |

---

## 8. How a file travels

### 8.1 Step by step

```mermaid
sequenceDiagram
  participant A as Sender
  participant R as Relay
  participant B as Receiver
  A->>R: Offer (encrypted): names, sizes, connection details
  R->>B: Offer
  B->>B: Shows Accept, or accepts by itself for trusted people
  B->>R: Answer (encrypted): connection details, where to resume
  R->>A: Answer
  A->>B: Direct link opens
  loop Every file
    A->>B: Pieces of 60 KB, each encrypted
    A->>B: Final check value for the file
  end
  B->>B: Checks every file
  B->>A: OK, delivered and checked
```

### 8.2 Sending
- A file is cut into **60 KB pieces**. That stays under Safari's 64 KB message limit once encryption is added.
- It is read from disk in blocks of about 4 MB, with the next block already being read.
- **16 pieces** are hashed and encrypted at the same time.
- Sending pauses when 8 MB is waiting to go out, and continues as soon as that falls to 2 MB.
- Every piece has its own number built into the encryption, so pieces can't be swapped, repeated or altered.

### 8.3 Receiving
- Each piece starts decrypting as it arrives, but they are checked strictly in order.
- Data is written to storage about 1 MB at a time, by a background worker, so a 2 GB video never has to fit in memory.
- Progress only counts once data is on disk.

### 8.4 The check
Each file has a running SHA-256 chain. The new value is the hash of the old value plus the hash of the next piece. If a
single byte is wrong, the final values differ and the file is refused. It uses the same small amount of memory for a
10 KB photo and a 100 GB video.

### 8.5 When the connection drops
- The receiver writes down its position every few seconds.
- The sender tries again after about 3 seconds and keeps its own copy if the problem lasts.
- On reconnecting, the receiver says which piece it needs next, and sending continues from there.
- If a friend seems to have left Drop, they get a "your transfer is paused" notification.

### 8.6 Finding a route
WebRTC tries a direct route using public STUN servers, which tell each device its outside address. Some networks block
direct links. For those, a TURN relay can pass the encrypted bytes along.

> **Current gap:** the code for TURN exists, but the live site answers that no relay is set up. On networks that block
> direct links, transfers will fail. See [section 16.1](#161-do-these-first).

---

## 9. Every feature, and how it works

### 9.1 Sending

| Feature | How it works |
|---|---|
| **Send files** | Choose photos, files or a folder, then a person. iPhone is asked for original HEIC and HEVC files |
| **Favourites** | Their files arrive without the Accept tap, if there is enough space |
| **Queue** | Files for someone who's away are copied to private storage. When both are open, sending starts by itself |
| **Send now** | Encrypted files wait on Drop's server for up to 7 days. Up to 1 GB each time |
| **Groups** | One separate encrypted transfer per person, with a card showing who has it |
| **One-time link** | For someone who isn't a friend. Works once, for 30 minutes, and leaves no contact or history |
| **Ask for files** | A friend gets a request. What they send back comes straight in |
| **Everyone nearby** | See 9.2 |
| **iPhone Shortcut** | Opens `#share=` with a link or text. It can't carry photos or files |
| **Android share** | Drop appears in the share menu when installed, and accepts any file |

### 9.2 People nearby
Devices on one Wi-Fi normally share a public internet address. The server turns that address into a secret room name
that can't be reversed. Phones in the same room see each other's names. Every nearby transfer needs an Accept and shows
a safety code.

**Send to everyone nearby** adds pacing, so one phone can serve a full room:

- At most 10 people are being asked at a time.
- Someone who hasn't answered in 30 seconds stops holding up the queue, but can still accept.
- At most 3 transfers move data at once, and the others wait in line.
- A batch can hold up to 100 people. People who arrive in the next 5 minutes can be included.
- One card sums up the result. Receivers can decline everything from one sender in one tap.

### 9.3 Scanners and editor
- **Document scanner.** Finds the four edges of a page, waits until it's still, takes the photo and straightens it.
  Looks are Colour, Clean and Black and white. Pages become one PDF, which can have a password (AES-256). All of this
  happens on the phone.
- **Page finding.** The picture is shrunk to grey, strong edges are found, straight lines are drawn through them, and
  every sensible four-sided shape is scored. The best one wins if it is good enough.
- **Code scanner.** Uses the phone's own reader where available, and jsQR as well. It can also read a code from a
  screenshot.
- **Photo editor.** Crop, rotate, flip, draw and blur. An edited photo is a new image, so it is no longer the
  untouched original.

### 9.4 Receiving and keeping
- View photos and videos before saving.
- Save to Photos on iPhone, Downloads on Android, or a chosen folder on laptops.
- Large laptop downloads stream from private storage, so size isn't limited by memory.
- Received files stay in Drop for up to 7 days unless cleared. Saved copies can be cleared automatically.
- Send a reaction back: ❤️ 👍 😂 🙏 🔥

### 9.5 Share my location
- Only the person sharing can start it. It lasts 15 minutes, 1 hour, 8 hours, or until they stop it.
- **Until I stop** is sent as an 8-hour share that every message renews. If a phone goes quiet without saying goodbye,
  the friend keeps its last position for 7 days.
- A position is sent after a meaningful move, no more often than every 3 seconds and at least every 20 seconds.
- It is encrypted for that one friend, who can follow it on a live map in Drop.
- Map pictures come from OpenStreetMap, only while the live map is open. It sees the area being viewed, not who is
  sharing.
- It only updates while Drop is open on screen. Otherwise the friend sees the last position marked "paused".
- When sharing ends, the last position is cleared from the mailbox.

### 9.6 Notifications and the bell
- **Notifications** wake a friend whose Drop is closed. The push contains an id, a count and a type. The friend's own
  device fills in the name.
- A push is sent for files on offer, a paused transfer, queued files, a reaction, a request for files, and the start of a
  shared location. The words live in `web/sw.js` and `Push.java`, and `tools/test-notify.mjs` checks they match.
- The location push goes only to devices that have words for it: their push address is marked `loc`. It says nothing
  about where anyone is, but the server can tell that a location share began.
- **The bell** lists recent events on this device only. It holds up to 60 entries for up to 30 days. It also tells about
  a new login, a friend who accepted, and what's new in Drop.
- **What's new** appears once per update, in the bell only, never as a pop-up. For an update worth telling about: raise
  `NEWS` in `drop.js` to the cache version, and rewrite the entry's text and the page `setNews` in `index.html`.

- **A new version is ready.** After each release, people hear about it in three places:
  - **A pop-up** in any Drop that was left open, with Update now and Later. It waits while something is being sent or
    received, or another sheet is open. After Later, it asks again a day later.
  - **An entry in the bell**, which goes away once the update is done.
  - **A notification** on devices whose Drop is closed, if notifications are on. `update-notice` looks at the live
    version every 10 minutes and tells each device that doesn't have it yet, once.
  - Opening Drop always loads the newest version, so someone who had it closed only sees "Drop is up to date".
  - The Android app gets the pop-up and the bell entry. Its notification needs words in `Push.java` and a new app version.

### 9.7 App lock
Face ID, fingerprint or a PIN. It locks again after more than a minute away. It hides the screen from someone holding
your phone. It does **not** encrypt what's stored.

---

## 10. The server functions

All of them are small and run on Netlify. Stored data uses Netlify Blobs.

| Address | Job | What it can see | How long it keeps it |
|---|---|---|---|
| `/api/ping` | Sends a push notification | Push address, sender's id, a count, a type | Not stored by this one |
| `/api/mailbox` | One small note per friend pair | Two ids and scrambled text | Until replaced |
| `/api/near` | Turns a network address into a room name | The address, while answering | Not stored |
| `/api/turn` | Gives short-lived relay access | Nothing about files | Not stored |
| `/api/vault` | Keeps the encrypted backup | Scrambled data, time saved | Until deleted |
| `/api/logins` | Lists and ends logins | Random ids, times, scrambled names | Until logged out |
| `/api/inbox` | Holds waiting files | Scrambled data, sizes, times | Until collected, 7 days at most |
| `/api/updates` | Notes which devices want to hear about updates | Push address and Drop version, without a name or Drop id | Until notifications are off, or 90 days without opening Drop |
| `update-notice` | Sends "a new version is ready" after a release | As above | Runs every 10 minutes |
| `inbox-sweep` | Daily clean-up of old waiting files | As above | Runs once a day |

The mailbox note is reused for several things at once: the push address, queued files, reactions, requests and the
latest shared location. Each new note replaces the one before it.

---

## 11. What is stored where

### On the device: IndexedDB (`pr-drop`)

| Name | Contents |
|---|---|
| `me` | Id, name, public key, protected private key |
| `friends`, `groups` | Your people |
| `vault`, `login` | Backup keys and this browser's login id |
| `links` | Friend links still waiting to be used |
| `history` | The last 300 transfers: details only, no files |
| `received`, `partial`, `queue` | Finished, unfinished and waiting transfers |
| `asks`, `sentReacts` | Requests and reactions |
| `notices` | The bell |
| `shared` | Files just shared from another Android app |

### On the device: private file storage (OPFS, folder `drop`)
Received files, unfinished pieces and queued copies.

### On the device: local storage (names start with `drop-`)
Choices such as theme, app lock, automatic saving, nearby and scanner look, plus current location-sharing details.

### Where it isn't
There is no analytics, no advertising and no user database. Netlify may add its own badge script to pages. Drop's
security rules block parts of it.

---

## 12. Security: what protects you, and what doesn't

### What protects you
- **End-to-end encryption** for messages and files, with a new key for every transfer.
- **A second layer.** WebRTC encrypts the link, and Drop encrypts each piece inside it.
- **Strict page rules.** Only Drop's own scripts can run, and the page can only contact its own site, the relay, one
  address-lookup service and OpenStreetMap for map pictures. That makes it hard for injected code to send data elsewhere.
- **Your approval** before strangers can send you anything.
- **Separate secrets** for reading and changing server data.

### What doesn't, stated plainly
- **The relay is public.** It can't read messages, but whoever runs it can see that an id is active, when, and from
  which internet address. The names of people nearby are sent to the nearby room without encryption.
- **An outside service** (ipify) tells each phone its own address for nearby. It therefore sees that address.
- **The live map shows OpenStreetMap the area you look at,** along with your internet address.
- **Direct links reveal internet addresses** to the friend you're connected with. That's how direct links work.
- **You trust the website.** Someone who could change the code on the site could change what the app does. This is true
  of every web app.
- **Losing an unlocked phone is serious.** App lock covers the screen only. Remote log out depends on that phone coming
  online and running Drop.
- **A new passkey doesn't change your identity key.** Fully cutting off a stolen device would need new keys. That isn't
  built yet.
- **Mailbox notes can be overwritten.** A forged note can't be read or trusted by the receiver's phone, but it could
  replace a real one, because the server doesn't check who is writing.
- **No outside audit.** Nobody independent has reviewed the security.

---

## 13. What each phone can and can't do

| | iPhone | Android | Laptop |
|---|---|---|---|
| Install as an app | Safari, Add to Home Screen | Yes | Chrome or Edge |
| Appear in the share menu | No. Needs a Shortcut, for links and text only | Yes, when installed | No. Use drag and drop |
| Notifications | Only when added to the Home Screen | Yes | Yes |
| Keep sending in the background | No, it pauses | Not reliably | Usually, while the tab is open |
| Save received files | Photos or Files, through the share sheet | Downloads and Gallery | Downloads or a chosen folder |
| Sending whole folders | Zip it first | Depends on the browser | Yes |

Phones pause web pages that aren't on screen. This one rule explains most of Drop's limits: transfers need both people
to keep Drop open, and location pauses when you leave. Only a native app could change that.

---

## 14. Testing

| Script | Checks |
|---|---|
| `node tools/test-camera.mjs` | Finding pages in made-up photos, reading Drop codes from pictures |
| `node tools/test-many.mjs` | Pacing and progress when sending to everyone nearby (13 tests) |
| `node tools/test-location.mjs` | When to send a position and what to accept (14 checks) |
| `node tools/test-notify.mjs` | The words of every notification, in the browser and the Android app |
| `node tools/test-fit.mjs` | Drop fills the screen of every iPhone size, and nothing in `drop.css` can stop short |
| `node tools/test-update.mjs` | The version numbers match, and each device hears about an update once |

All passed on v45.

**Not covered**

- Nobody has reported a full test of the newest features on real phones.
- The login tests were run during development but aren't saved in the repo.
- The core of Drop (pairing, transfers, resuming, backup) has no test in the repo.
- Tests don't run automatically when code is pushed.

### A checklist for real phones
1. Add a friend in both directions, by QR code and by link.
2. Send a 1 GB video, switch off Wi-Fi halfway, and let it resume.
3. Send with one phone on mobile data and the other on Wi-Fi.
4. Restore the same user on another device with the passkey.
5. Save received files on that device, then log it out from the first.
6. Scan a paper page and check the text is sharp and not mirrored.
7. Scan a two-page document and check both pages are readable.
8. Send to everyone nearby with three phones.
9. Share a location, lock the phone, and check that it says "paused".

---

## 15. Known problems and unfinished work

| Item | Effect | State |
|---|---|---|
| Friends don't sync between logins | Each login replaces the whole backup. A friend added on one device can be lost when another saves | Not fixed. The most important one |
| No TURN relay on the live site | Transfers can fail between networks that block direct links | Code ready, needs setting up |
| Friend request, then sending before they accept | They may have you as a friend while you don't have them | Found by reading the code, not reproduced |
| Newest features untested on phones | Unknown problems are possible | Needs the checklist above |
| Offline QR | Planned | Not built |
| View-once photos | Planned | Not built |
| Netlify badge on the site | Harmless errors in the browser console | May be possible to turn off in Netlify |
| One very large `drop.js` | Harder to change safely | See 16.6 |

---

## 16. What can be added next

Effort is a rough comparison: small, medium or large.

### 16.1 Do these first

| Idea | Why | Effort |
|---|---|---|
| **Sync friends between logins** | Prevents lost friends. Merge changes instead of replacing the whole backup | Medium |
| **Set up TURN** | Lets transfers work on more mobile and office networks. Check Cloudflare's current prices | Small |
| **Test on real phones** | Four large features went live together | Small |
| **Fix the nearby friend request bug** | One-sided friendships are the kind of fault that has caused trouble before | Small |
| **"I lost my phone"** | One button to log it out, make new keys and tell friends' apps. Real protection against theft | Medium |

### 16.2 Identity and safety
- **New login alert:** "Drop was opened on a Windows PC. Not you?"
- **Log in by QR:** scan the laptop's code with your phone to become the same user there.
- **Name your devices,** and log out those unused for 90 days.
- **Ask for Face ID** before logging out others or deleting the user.
- **Block someone** permanently, not just until Drop is reopened.
- **Verified friends:** a tick after you have compared safety codes.
- **Signed mailbox writes,** so nobody else can replace a note.
- **Your own relay** instead of the public one, for privacy and reliability.

### 16.3 Sending and receiving
- **View once:** a photo that is deleted after viewing. It must say honestly that screenshots can't be prevented.
- **Live Photos and photo dates:** check what each phone keeps, and warn if something would be lost.
- **Remove location from photos:** an optional switch before sending. Off by default, because Drop sends originals.
- **Shared albums:** an event where everyone adds photos and everyone gets the originals.
- **Send later:** at a chosen time, or only on Wi-Fi.
- **Clipboard:** copy on the phone, paste on the laptop.
- **Text and voice notes** alongside files, without turning Drop into a chat app.
- **Longer one-time links** using the encrypted inbox, so the sender needn't stay open.
- **Several connections at once** for large files, if real tests show that it helps.
- **Search and filters** in history.

### 16.4 Camera and documents
- **Searchable PDFs** with text recognition on the phone.
- **Sign a PDF** and fill in simple forms.
- **ID card mode:** front and back on one page.
- **Combine and reorder** pages from existing PDFs.

### 16.5 Offline and emergency use
What is realistic, in order of difficulty:

| Situation | What could work | Limit |
|---|---|---|
| Same room, no internet | Pass connection details by QR code over a shared Wi-Fi or hotspot | Both phones must be on the same local network, with Drop already installed |
| A few words, no network at all | A message as a QR code | Only as far as a camera can see |
| Home or office network | A small relay on a laptop or Raspberry Pi | Only within that network's reach, and browsers restrict insecure local connections |
| Neighbourhood | Long-range radio (LoRa) devices | Extra hardware. Fine for short text or a position, not for photos |
| Phone-to-phone mesh | A native app using Bluetooth | Needs many nearby users |
| Another city or country with no internet | Satellite messaging | Not possible with a web app alone |

Two ideas that would help in an emergency while there is *some* connection:

- **Emergency contact:** one press sends your location and a short message, retrying until it gets through.
- **Low-data mode:** text and position first, small photo previews next, originals later.

Drop should never be someone's only way to call for help. It should say so on the screen.

### 16.6 Code health
- **Split `drop.js`** into browser modules, one feature at a time. This still needs no build step.
- **Tests for the core:** pairing, transfers, resuming, backup and logins.
- **Run every test on each push,** and block the release if one fails.
- **A preview site** for trying a version on phones before it goes live.
- **Generate the cache version automatically,** so branches never clash.
- **Problem reports the user chooses to send,** with no names or files.
- **Clean up** the old worktrees and branches, and the leftover "Phone Remote" comment.
- **Limit server use** per person, so one user can't fill the storage or run up costs.

### 16.7 A native app, one day
A small native app would unlock what the web can't do: a place in the iPhone share sheet for photos, transfers in the
background, continuous location, and Bluetooth. It could reuse the same encryption and server. The cost is app store
review, fees and more code to maintain. It makes sense if the background and share sheet limits remain the main
complaints.

### 16.8 What to be careful about
- Don't become a chat app. Every feature should help something move from one person to another.
- Don't add accounts, feeds or tracking.
- Don't hide limits. Honest wording is part of the product.
- Remove something when adding something, if Home starts to feel crowded.

---

## 17. Reference: maps, limits and glossary

### 17.1 Limits

| What | Limit |
|---|---|
| Live transfer size | No fixed limit. Depends on free browser storage |
| Send now | 1 GB each, 2 GB and 20 sends waiting per person |
| Waiting on the server | 7 days |
| Received files in Drop | 7 days unless cleared |
| One-time file link | 1 use, 30 minutes |
| Friend link | 1 use, 24 hours |
| Friend code on screen | 10 minutes |
| Everyone nearby | 100 people, 10 asked at a time, 3 sending |
| Shared location | 8 hours at most, or until stopped |
| History | 300 entries |
| Bell | 60 entries, 30 days |
| Logins listed | 50 |

### 17.2 Links Drop understands

| Link | Meaning |
|---|---|
| `/#a=...` | Add a friend |
| `/#add=...` | Add a friend, older form |
| `/#get=...` | Get files from a one-time link |
| `/#share=...` | Link or text from an iPhone Shortcut |

### 17.3 Messages between devices

| Message | Meaning |
|---|---|
| `hello`, `welcome` | Pairing |
| `befriend`, `befriendNo` | Nearby friend request, and declining it |
| `here`, `hereAck` | "I'm here", and the reply |
| `offer`, `answer` | Start a transfer |
| `decline`, `cancel`, `delivered` | How a transfer ended |
| `get` | Open a one-time link |
| `ask`, `askx`, `askno` | Requests for files |
| `react` | A reaction |
| `inbox`, `collected` | Files left on the server, and collected |
| `loc`, `locStop` | Shared location |
| `pushaddr` | Mailbox note |
| `rekey` | A friend moved to a new key |
| `bye` | Removed as a friend |

### 17.4 Glossary

| Word | Meaning |
|---|---|
| **AES-256-GCM** | Encryption that also detects changes |
| **Cache version** | The number that refreshes installed copies of Drop |
| **CSP** | Browser rules for what a page may load and contact |
| **ECDH** | A way for two devices to work out the same secret without sending it |
| **HKDF** | Makes several separate keys from one secret |
| **IndexedDB** | A small database inside the browser |
| **MQTT** | A simple system for passing small messages |
| **OPFS** | Private file storage inside the browser |
| **Passkey** | A login kept by your phone and unlocked with Face ID or a fingerprint |
| **PWA** | A website that can be installed like an app |
| **Service worker** | A script that runs behind the page for offline use and notifications |
| **SHA-256** | A fingerprint for data. Any change gives a different result |
| **STUN / TURN** | Helps devices find each other / passes data when they can't connect directly |
| **WebRTC** | Direct connections between browsers |

### 17.5 Every commit

| Date | Commit | Change |
|---|---|---|
| 6 Dec | `73771aa` | Drop in its own repo and site |
| 6 Dec | `5972bca` | Scanner opens above the Add friend box |
| 6 Dec | `63a8154` | Tabs, themes, messages above sheets |
| 6 Dec | `2fed0de` | Calm redesign |
| 6 Dec | `0cb8e6b` | Laptop layout, message bubble, QR style |
| 6 Dec | `2a554dc` | Swipe between tabs |
| 7 Dec | `80af88c` | Viewer for received photos and videos |
| 7 Dec | `b629c4c` | Favourites, reactions, queue, one-time links, nearby |
| 7 Dec | `4f5ed72` | Nearby across IPv4 and IPv6 |
| 7 Dec | `877e34f` | One Add friend button |
| 7 Dec | `90d919a` | Nearby refresh button |
| 7 Dec | `1bfe05e` | Phone Remote link removed from Settings |
| 7 Dec | `5a035c7` | Statistics tiles removed, online dots added |
| 7 Dec | `0af4bee` | Phone Remote suggestion removed from Home |
| 8 Dec | `37a62aa` | Resume after closing or restarting |
| 8 Dec | `a160bac` | Scan documents into a PDF |
| 8 Dec | `9ad13cb` | Scan and share |
| 8 Dec | `c4e7e28` | My devices, asks, groups, photo editor, PDF lock |
| 8 Dec | `eac84d7` | Send and Scan buttons side by side |
| 8 Dec | `c8a20b2` | Send to… as three choices |
| 8 Dec | `fb08af4` | Share Drop from Settings |
| 8 Dec | `be38fe7` | Drop mark inside QR codes |
| 8 Dec | `0ce5335` | Friend scanner opens correctly again |
| 8 Dec | `5199bef` | Saved media appears in the Gallery |
| 11 Dec | `770bd00` | Readable codes, better scanner, nearby friend requests |
| 11 Dec | `f54ad81` | Own devices linked on both sides |
| 14 Dec | `87a0d95` | One user everywhere, passkey backup |
| 14 Dec | `db270cd` | Faster transfers |
| 15 Dec | `3043603` | iPhone Shortcut for links and text |
| 17 Dec | `53546b1` | Send and forget |
| 18 Dec | `c547816` | Scanned pages never mirrored |
| 18 Dec | `1b7b317` | Flip in the photo editor |
| 18 Dec | `ec2f96a` | Notification card only when off |
| 25 Dec | `9ef6b6b` | Share my location |
| 25 Dec | `d5c95b9` | Merge |
| 25 Dec | `02dcc62` | Cache version v32 |
| 26 Dec | `9d98ce3` | Send to everyone nearby |
| 26 Dec | `4eeac32` | Nearby batch keeps new friends |
| 26 Dec | `9f89638` | Live scanner, code scanner and camera |
| 26 Dec | `c452cde` | Centred layout and the bell |
| 26 Dec | `5b45c9a` | Merge of nearby sending |
| 26 Dec | `4eacb41` | Where you're logged in |
| 26 Dec | `4514d12` | Merge, v34 |
| 26 Dec | `e22d271` | Merge into the camera branch |
| 26 Dec | `f7c6885` | Camera merged, v35 |
| 26 Dec | `a026351` | Live map for shared location |
| 26 Dec | `3ab1930` | Cache version v36 |
| 26 Dec | `aa6c47e` | Selfies saved as previewed, this book added, v37 |
| 26 Dec | `a1a6cb8` | Drop's camera removed, v43 |
| 27 Dec | `6318cf1` | Share location until stopped, v44, Android app 3 |
| 27 Dec | `02d9e6c` | Android app 3 offered in the apps |
| 27 Dec | `6fd72d9` | Notifications match the new features, What's new, v45, Android app 4 |
| 27 Dec | `fa913a5` | Android app 4 offered in the apps |
| 27 Dec | `ae03022` | A slim location bar with a Stop for each friend; the header stays clear of the clock, v46 |
| 27 Dec | `24be8fa` | The new look: friends first on Home, a solid bar with names, every page and sheet tidied, v47 |
| 27 Dec | `5ffc88c` | The softer violet and neutral greys are back, no more big bright panel; no zooming, and the page fits every screen; how to stop the camera question; What's new, v48 |
| 27 Dec | `637c18f` | A deep, dark purple instead of the bright one, v49 |
| 27 Dec | `aa64e76` | One friends list on Home, instead of faces and a list, v50 |
| 29 Dec | `f1e2fda` | Drop fills the whole iPhone screen, no black strip at the bottom; a check for every release, v51 |
| 29 Dec | (this one) | A pop-up, a bell entry and a notification when a new version is ready, v52 |

---

*Keep this book useful: when a feature ships, add it to sections 4, 9 and 17.5, and update sections 15 and 16.*
