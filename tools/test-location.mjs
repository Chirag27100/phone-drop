// Checks the "share my location" rules in web/drop.js (the part between LOC-PURE-START and
// LOC-PURE-END, which has no page in it): when to send, what's accepted, how the viewer's card
// follows live messages and mailbox notes, and the Maps links.   node tools/test-location.mjs
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const src = readFileSync(new URL('../web/drop.js', import.meta.url), 'utf8');
const part = src.split('// LOC-PURE-START')[1].split('// LOC-PURE-END')[0];
const LOC = new Function(part + '\nreturn LOC;')();

let n = 0;
const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const MIN = 60e3, now = 1_800_000_000_000;
const home = { lat: 51.5007, lon: -0.1246, acc: 10, at: now };
const moved = (m, acc = 10) => ({ lat: home.lat + m / 111_320, lon: home.lon, acc, at: now }); // m metres north

t('distance', () => {
  assert.ok(Math.abs(LOC.dist(home, moved(100)) - 100) < 1);
  assert.equal(LOC.dist(home, home), 0);
});

t('first fix is sent at once', () => {
  assert.equal(LOC.shouldSend(null, home, now), true);
  assert.equal(LOC.shouldSend(null, null, now), false);
});

t('not more often than every 3 s, even when moving', () => {
  const sent = { ...home, sentAt: now };
  assert.equal(LOC.shouldSend(sent, moved(500), now + 2e3), false);
  assert.equal(LOC.shouldSend(sent, moved(500), now + 4e3), true);
});

t('standing still: only every 20 s', () => {
  const sent = { ...home, sentAt: now };
  assert.equal(LOC.shouldSend(sent, moved(5), now + 15e3), false);
  assert.equal(LOC.shouldSend(sent, moved(5), now + 20e3), true);
});

t('moves count once past max(8 m, accuracy up to 60 m)', () => {
  const sent = { ...home, sentAt: now };
  assert.equal(LOC.shouldSend(sent, moved(9), now + 5e3), false);
  assert.equal(LOC.shouldSend(sent, moved(12), now + 5e3), true);
  assert.equal(LOC.shouldSend(sent, moved(60, 80), now + 15e3), false); // inside the fix's error
  assert.equal(LOC.shouldSend(sent, moved(70, 2000), now + 15e3), true); // capped at 60 m
});

t('a much sharper fix is sent', () => {
  const sent = { ...home, acc: 200, sentAt: now };
  assert.equal(LOC.shouldSend(sent, { ...home, acc: 15 }, now + 15e3), true);
});

t('payload rounds and marks paused', () => {
  const p = LOC.payload({ sid: 'abcdefgh', until: now + MIN }, { lat: 1.123456789, lon: 2.987654321, acc: 12.7, at: now }, true);
  assert.deepEqual(p, { sid: 'abcdefgh', until: now + MIN, lat: 1.123457, lon: 2.987654, acc: 13, at: now, paused: true });
  assert.deepEqual(LOC.payload({ sid: 'abcdefgh', until: 5 }, null, false), { sid: 'abcdefgh', until: 5 });
});

t('clean rejects bad or expired messages', () => {
  const ok = { sid: 'abcdefgh', until: now + MIN, lat: 1, lon: 2, acc: 5, at: now };
  assert.ok(LOC.clean(ok, now));
  assert.equal(LOC.clean({ ...ok, sid: 'x' }, now), null);
  assert.equal(LOC.clean({ ...ok, sid: '<script>' }, now), null);
  assert.equal(LOC.clean({ ...ok, until: now - 1 }, now), null);
  assert.equal(LOC.clean({ ...ok, until: now + 9 * 60 * MIN }, now), null); // longer than 8 h
  assert.equal(LOC.clean({ ...ok, lat: 91 }, now), null);
  assert.equal(LOC.clean({ ...ok, lon: 'x' }, now), null);
  assert.equal(LOC.clean({ ...ok, lat: undefined }, now), null); // half a position
  assert.equal(LOC.clean({ ...ok, at: now + 1e6 }, now).at, now); // clock ahead: not in the future
  const started = LOC.clean({ sid: 'abcdefgh', until: now + MIN }, now);
  assert.equal(started.lat, undefined);
  assert.equal(LOC.clean({ ...ok, paused: 'yes' }, now).paused, false);
});

t('viewer: live messages, older ones ignored, hide kept for the same share', () => {
  const m1 = LOC.clean({ sid: 'abcdefgh', until: now + MIN, lat: 1, lon: 2, acc: 5, at: now }, now);
  let s = LOC.merge(null, m1, now, now);
  assert.equal(s.lat, 1); assert.equal(s.hidden, false);
  s = { ...s, hidden: true };
  const m2 = LOC.clean({ sid: 'abcdefgh', until: now + MIN, lat: 3, lon: 4, acc: 5, at: now + 30e3 }, now + 30e3);
  s = LOC.merge(s, m2, now + 30e3, now + 30e3);
  assert.equal(s.lat, 3); assert.equal(s.hidden, true);
  assert.equal(LOC.merge(s, m1, now, now + 31e3).lat, 3); // an older message doesn't win
  // paused without a position keeps the last one
  const p = LOC.clean({ sid: 'abcdefgh', until: now + MIN, paused: true }, now + 40e3);
  const sp = LOC.merge(s, p, now + 40e3, now + 40e3);
  assert.equal(sp.lat, 3); assert.equal(sp.paused, true);
  // a new share shows again
  const n1 = LOC.clean({ sid: 'zzzzzzzz', until: now + 2 * MIN }, now + 50e3);
  assert.equal(LOC.merge(s, n1, now + 50e3, now + 50e3).hidden, false);
  // stop
  assert.equal(LOC.stopped(s, 'abcdefgh'), null);
  assert.equal(LOC.stopped(s, 'other123'), s);
  // expiry
  assert.equal(LOC.merge(s, null, 0, now + 2 * MIN), null);
});

t('until I stop: every message renews it, and old Drops accept it too', () => {
  const H = 60 * MIN, s = { sid: 'abcdefgh', until: LOC.EVER }, fix = { lat: 1, lon: 2, acc: 5, at: now };
  const m = LOC.payload(s, fix, false, now); assert.equal(m.ever, true); assert.equal(m.until, now + 8 * H);
  assert.equal(LOC.payload(s, fix, false, now + 90 * 24 * H).until, now + (90 * 24 + 8) * H); // three months later
  const { ever, ...old } = m; assert.ok(LOC.clean(old, now)); // what a Drop from before reads
  const c = LOC.merge(null, LOC.clean(m, now), now, now);
  assert.equal(c.ever, true); assert.equal(LOC.theirs(c, now), 'until they stop it');
  assert.ok(LOC.merge(c, null, 0, now + 6 * 24 * H));             // quiet for days: the last place is still there
  assert.equal(LOC.merge(c, null, 0, now + 8 * 24 * H), null);    // but not for good, if their phone never said goodbye
  assert.ok(LOC.fromNote(null, m, now, now + 5 * 24 * H));        // found in the mailbox days later
  assert.equal(LOC.fromNote(null, m, now, now + 8 * 24 * H), null);
  assert.equal(LOC.fromNote(c, null, now + 1e3, now + 1e3), null); assert.equal(LOC.stopped(c, 'abcdefgh'), null); // Stop always wins
  assert.equal(LOC.clean({ ...m, until: now + 9 * H }, now), null); assert.equal(LOC.clean({ ...m, until: 'x' }, now), null);
  assert.equal(LOC.clean({ ...m, ever: 'yes', until: now - 1 }, now), null);
  assert.equal(LOC.theirs({ until: now + H }, now), '1 h left'); assert.equal(LOC.left(LOC.EVER - now), 'until you stop it');
});

t('viewer: mailbox notes', () => {
  const loc = { sid: 'abcdefgh', until: now + MIN, lat: 1, lon: 2, acc: 5, at: now };
  const s = LOC.fromNote(null, loc, now, now);
  assert.equal(s.lat, 1);
  assert.equal(LOC.fromNote(s, null, now + 1e3, now + 1e3), null);    // they stopped after it
  assert.equal(LOC.fromNote(s, null, now - 1e3, now + 1e3), s);       // a note from before: keep the live one
  assert.equal(LOC.fromNote(null, null, now, now), null);
  assert.equal(LOC.fromNote(null, { ...loc, until: now - 1 }, now, now), null); // ran out while they were away
  assert.equal(LOC.fromNote(s, null, now - 1e3, now + 2 * MIN), null); // expired anyway
});

t('live map: projection, pictures, speed', () => {
  const p = LOC.project(51.5007, -0.1246, 16), b = LOC.unproject(p.x, p.y, 16);
  assert.ok(Math.abs(b.lat - 51.5007) < 1e-9 && Math.abs(b.lon + 0.1246) < 1e-9);
  assert.deepEqual([Math.floor(p.x / 256), Math.floor(p.y / 256)], [32745, 21794]); // same as OpenStreetMap's own formula (asinh of tan)
  const ts = LOC.tiles(p, 360, 400, 16, 16);
  assert.ok(ts.length >= 6 && ts.length <= 9 && ts.some(q => q.key === '16/32745/21794'));
  assert.ok(LOC.tiles(LOC.project(0, 179.99, 5), 600, 400, 5, 5).every(q => q.wx >= 0 && q.wx < 32)); // over the date line
  const at100 = LOC.project(moved(100).lat, home.lon, 16);
  assert.ok(Math.abs((LOC.project(home.lat, home.lon, 16).y - at100.y) * LOC.metresPerPx(home.lat, 16) - 100) < 1);
  const walk = [0, 5, 10, 15].map(s => ({ ...moved(s * 1.4), at: now + s * 1e3 }));
  assert.ok(Math.abs(LOC.speed(walk, now + 15e3) - 5) < 0.3);
  assert.equal(LOC.speed(walk, now + 60e3), 0); assert.equal(LOC.speed([], now), 0);
});

t('maps links', () => {
  assert.equal(LOC.mapsUrl(51.5007, -0.1246, 'Mum & Dad', true), 'https://maps.apple.com/?ll=51.500700,-0.124600&q=Mum%20%26%20Dad');
  assert.equal(LOC.mapsUrl(51.5007, -0.1246, 'x', false), 'https://www.google.com/maps/search/?api=1&query=51.500700,-0.124600');
});

t('words', () => {
  assert.equal(LOC.ago(20e3), 'just now');
  assert.equal(LOC.ago(5 * MIN + 3e3), '5 min ago');
  assert.equal(LOC.ago(65 * MIN), '1 h 5 min ago');
  assert.equal(LOC.left(59 * MIN + 1), '1 h left');
  assert.equal(LOC.left(8 * 60 * MIN), '8 h left');
  assert.equal(LOC.left(14 * MIN + 10e3), '15 min left');
  assert.equal(LOC.accText(12.4), 'within 12 m');
  assert.equal(LOC.accText(2500), 'within 2.5 km');
  assert.equal(LOC.accText(null), '');
});

console.log(`\n${n} checks passed`);
