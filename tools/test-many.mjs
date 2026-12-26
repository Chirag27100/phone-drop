// Tests for "send to everyone nearby": the pacing and progress logic in web/drop.js.
// Runs the part between "many:pure-begin" and "many:pure-end" in Node, with a fake startSend and
// fake receivers that accept, decline, ignore or leave. Run: node tools/test-many.mjs
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const src = readFileSync(new URL('../web/drop.js', import.meta.url), 'utf8');
const a = src.indexOf('// ---- many:pure-begin'), b = src.indexOf('// ---- many:pure-end');
assert.ok(a > 0 && b > a, 'pure block markers not found');
const M = new Function(src.slice(a, b) + '\nreturn { MANY_SEND, MANY_ASK, MANY_ASK_SLOW, MANY_JOIN, MANY_MAX, MANY_DONE, manyStatus, manyLoad, manyPlan, manySummary, manyJoiners, manyJoinOpen, manyHere };')();

let pass = 0;
const test = (name, fn) => { fn(); pass++; console.log('ok -', name); };

// A tiny world: a batch, transfers keyed by person, a clock, and the same steps manyStep takes
function world(n, opts = {}) {
  let seed = opts.seed || 1;
  const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const b = { id: 'b1', everyone: !!opts.everyone, at: 0, cancelled: false, noJoin: false, people: [] };
  for (let i = 0; i < n; i++) b.people.push({ id: 'p' + i, name: 'P' + i, status: 'queued', askedAt: 0 });
  const xs = new Map(), here = new Set(b.people.map(p => p.id));
  const fate = new Map(); // how each person behaves
  let now = 0, maxActive = 0, maxAsking = 0, started = 0;
  const behave = id => {
    if (!fate.has(id)) {
      const r = rnd();
      fate.set(id, r < (opts.decline ?? 0.15) ? 'decline' : r < (opts.decline ?? 0.15) + (opts.ignore ?? 0.1) ? 'ignore' : 'accept');
    }
    return fate.get(id);
  };
  const startSend = p => { started++; xs.set(p.id, { xid: 'x' + p.id, fid: p.id, state: 'connecting', answered: false, done: 0, total: 100, at: now, acceptAt: now + 1000 + Math.floor(rnd() * 20000) }); };
  const step = () => {
    // receivers
    for (const [id, x] of xs) {
      if (M.MANY_DONE.includes(x.state)) continue;
      const f = behave(id);
      if (!x.answered && now >= x.acceptAt) {
        if (f === 'decline') x.state = 'declined';
        else if (f === 'accept') { x.answered = true; x.state = 'connecting'; x.manyHeld = true; x.manyHeldAt = now; x.manyGo = false; } // channel open: the gate
        else if (now - x.at > 6000) x.state = 'waiting';
      }
      if (x.state === 'sending') { x.done += 10 + Math.floor(rnd() * 30); if (x.done >= x.total) { x.done = x.total; x.state = 'done'; } }
      if (opts.drop && x.state === 'sending' && rnd() < opts.drop) { x.state = 'lost'; x.manyGo = false; }
      if (x.state === 'lost' && rnd() < 0.3) { x.state = 'connecting'; x.manyHeld = true; x.manyHeldAt = now; } // reconnected: back through the gate
    }
    if (opts.onTick) opts.onTick({ b, xs, here, now });
    // manyStep
    for (const n of M.manyJoiners(b, [...here].map(id => ({ id, name: id, pub: 'k' })), now)) b.people.push({ id: n.id, name: n.name, status: 'queued', askedAt: 0 });
    const plan = M.manyPlan(b, p => xs.get(p.id) || null, p => here.has(p.id), now);
    for (const p of plan.left) p.status = 'left';
    for (const p of plan.stale) p.status = 'failed';
    for (const p of plan.ask) { p.status = 'asked'; p.askedAt = now; startSend(p); }
    for (const x of plan.go) { x.manyHeld = false; x.manyGo = true; x.state = 'sending'; }
    // invariants
    let active = 0, asking = 0;
    for (const p of b.people) {
      const x = xs.get(p.id);
      if (!x || M.MANY_DONE.includes(x.state)) continue;
      if (x.state === 'sending') active++;
      if (!x.answered && now - p.askedAt < M.MANY_ASK_SLOW) asking++;
    }
    maxActive = Math.max(maxActive, active); maxAsking = Math.max(maxAsking, asking);
    now += 500;
  };
  const summary = () => M.manySummary(b.people.map(p => M.manyStatus(p, xs.get(p.id))));
  const run = (limit = 4000) => { for (let i = 0; i < limit; i++) { step(); const s = summary(); if (s.finished && !M.manyJoinOpen(b, now)) return s; } return summary(); };
  return { b, xs, here, step, run, summary, get now() { return now; }, get maxActive() { return maxActive; }, get maxAsking() { return maxAsking; }, get started() { return started; } };
}

test('summary text reads like the card', () => {
  const s = M.manySummary(['done', 'done', 'done', 'done', 'done', 'done', 'done', 'declined', 'declined', 'asked', 'queued', 'line']);
  assert.equal(s.text, 'Sent to 7 of 12, 2 declined, 3 waiting');
  assert.equal(s.finished, false);
  const f = M.manySummary(['done', 'declined', 'failed', 'cancelled', 'skipped', 'left']);
  assert.equal(f.text, 'Sent to 1 of 6, 1 declined, 1 failed, 2 cancelled, 1 left');
  assert.equal(f.finished, true);
});

test('status of one person follows their transfer', () => {
  const p = { status: 'asked' };
  assert.equal(M.manyStatus({ status: 'queued' }, null), 'queued');
  assert.equal(M.manyStatus(p, { state: 'connecting' }), 'asked');
  assert.equal(M.manyStatus(p, { state: 'waiting' }), 'asked');
  assert.equal(M.manyStatus(p, { state: 'connecting', answered: true, manyHeld: true }), 'line');
  assert.equal(M.manyStatus(p, { state: 'connecting', answered: true }), 'sending');
  assert.equal(M.manyStatus(p, { state: 'sending', manyGo: true }), 'sending');
  assert.equal(M.manyStatus(p, { state: 'lost', answered: true, manyHeld: true }), 'paused');
  assert.equal(M.manyStatus(p, { state: 'lost' }), 'asked');
  for (const s of M.MANY_DONE) assert.equal(M.manyStatus(p, { state: s, manyHeld: true }), s);
});

test('a class of 30: never more than 3 sending or 10 asking, everyone asked, all settle', () => {
  const w = world(30, { seed: 7 });
  const s = w.run();
  assert.ok(w.maxActive <= M.MANY_SEND, 'max sending ' + w.maxActive);
  assert.equal(w.maxActive, M.MANY_SEND, 'the slots are used');
  assert.ok(w.maxAsking <= M.MANY_ASK, 'max asking ' + w.maxAsking);
  assert.equal(w.started, 30, 'each person asked exactly once');
  assert.equal(s.total, 30);
  assert.equal(s.sending + s.line + s.queued, 0);
  assert.equal(s.done + s.declined + s.asked, 30, s.text); // ignored offers stay open ("waiting")
  console.log('   ', s.text);
});

test('people who never answer do not block the line', () => {
  const w = world(25, { seed: 3, decline: 0, ignore: 1 }); // nobody answers
  for (let i = 0; i < Math.ceil((M.MANY_ASK_SLOW * 3) / 500) + 4; i++) w.step();
  assert.equal(w.started, 25, 'all asked after a few slow periods');
  assert.equal(w.summary().waiting, 25);
});

test('first to accept, first served; a slot frees when one finishes or the link drops', () => {
  const w = world(12, { seed: 11, decline: 0, ignore: 0, drop: 0.05 });
  const s = w.run();
  assert.ok(w.maxActive <= M.MANY_SEND);
  assert.equal(s.done, 12, s.text);
});

test('leaving before being asked is skipped, joining an "everyone" send is asked', () => {
  let joined = false;
  const w = world(15, { seed: 5, everyone: true, decline: 0, ignore: 0, onTick: ({ here, now }) => {
    if (now === 0) { here.delete('p14'); here.delete('p13'); } // gone before their turn (10 are asked first)
    if (now === 5000 && !joined) { here.add('new1'); here.add('new2'); joined = true; }
  } });
  const s = w.run();
  assert.equal(s.left, 2, s.text);
  assert.equal(s.total, 17, 'two joined');
  assert.equal(s.done, 15, s.text);
});

test('someone who became a friend while in line is still here, not "left"', () => {
  const now = 100000, nearby = [{ id: 'friend', seen: now - 1000 }, { id: 'gone', seen: now - 50000 }]; // the map keeps friends; nearList hides them
  const here = M.manyHere(nearby, now);
  const b = { cancelled: false, people: ['friend', 'gone', 'bye'].map(id => ({ id, status: 'queued', askedAt: 0 })) };
  const plan = M.manyPlan(b, () => null, p => here.has(p.id), now);
  assert.deepEqual(plan.ask.map(p => p.id), ['friend']);
  assert.deepEqual(plan.left.map(p => p.id), ['gone', 'bye']);
});

test('ticked people: nobody who joins is added', () => {
  const w = world(3, { seed: 2, decline: 0, ignore: 0, onTick: ({ here }) => here.add('stranger') });
  const s = w.run();
  assert.equal(s.total, 3);
});

test('joining stops after the window, at the cap, after Don\'t ask newcomers, and after cancel', () => {
  const b = { everyone: true, at: 0, people: [{ id: 'a' }], cancelled: false, noJoin: false };
  const present = [{ id: 'a' }, { id: 'b' }];
  assert.deepEqual(M.manyJoiners(b, present, 1000).map(n => n.id), ['b']);
  assert.equal(M.manyJoiners(b, present, M.MANY_JOIN + 1).length, 0);
  assert.equal(M.manyJoiners({ ...b, noJoin: true }, present, 1000).length, 0);
  assert.equal(M.manyJoiners({ ...b, cancelled: true }, present, 1000).length, 0);
  const full = { ...b, people: Array.from({ length: M.MANY_MAX }, (_, i) => ({ id: 'p' + i })) };
  assert.equal(M.manyJoiners(full, present, 1000).length, 0);
});

test('cancel all: nobody new is asked or released', () => {
  const w = world(20, { seed: 9, decline: 0, ignore: 0 });
  for (let i = 0; i < 6; i++) w.step();
  const before = w.started;
  w.b.cancelled = true;
  for (const p of w.b.people) {
    const x = w.xs.get(p.id);
    if (!x) { if (p.status === 'queued' || p.status === 'asked') p.status = 'skipped'; }
    else if (!M.MANY_DONE.includes(x.state)) { x.state = 'cancelled'; x.manyHeld = false; }
  }
  for (let i = 0; i < 50; i++) w.step();
  assert.equal(w.started, before);
  const s = w.summary();
  assert.ok(s.finished, s.text);
  assert.equal(s.cancelled + s.skipped, 20 - s.done, s.text);
});

test('an ask that never became a transfer is marked failed, not waiting forever', () => {
  const b = { people: [{ id: 'a', status: 'asked', askedAt: 0 }], cancelled: false };
  const plan = M.manyPlan(b, () => null, () => true, M.MANY_ASK_SLOW + 1);
  assert.deepEqual(plan.stale.map(p => p.id), ['a']);
});

test('two batches at once share the same limits', () => {
  const xs = new Map(), mk = k => ({ people: Array.from({ length: 8 }, (_, i) => {
    const id = k + i; xs.set(id, { state: 'connecting', answered: true, manyHeld: i > 1, manyHeldAt: i, manyGo: i < 2 });
    return { id, status: 'asked', askedAt: 0 }; }), cancelled: false });
  const a = mk('a'), b = mk('b'), xOf = p => xs.get(p.id);
  const la = M.manyLoad(a, xOf, 1), lb = M.manyLoad(b, xOf, 1);
  assert.equal(la.active + lb.active, 4);
  assert.equal(M.manyPlan(a, xOf, () => true, 1, { active: 4, asking: 0 }).go.length, 0);
  const load = { active: 1, asking: 0 };
  const n = M.manyPlan(a, xOf, () => true, 1, load).go.length + M.manyPlan(b, xOf, () => true, 1, load).go.length;
  assert.equal(n, 2);
});

test('planning a big class is cheap (no freeze)', () => {
  const b = { people: Array.from({ length: M.MANY_MAX }, (_, i) => ({ id: 'p' + i, status: 'queued', askedAt: 0 })), cancelled: false };
  const t = performance.now();
  for (let i = 0; i < 1000; i++) M.manyPlan(b, () => null, () => true, 0);
  const ms = (performance.now() - t) / 1000;
  assert.ok(ms < 1, `one plan took ${ms.toFixed(3)} ms`);
});

console.log(`\n${pass} tests passed`);
