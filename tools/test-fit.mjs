// Checks that Drop fills the real screen of each device: web/theme-boot.js measures it, and web/drop.css uses it.
// Run: node tools/test-fit.mjs   (before every release that touches the page's layout)
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const read = f => readFileSync(new URL('../' + f, import.meta.url), 'utf8');
const boot = read('web/theme-boot.js'), css = read('web/drop.css').replace(/\/\*[\s\S]*?\*\//g, '');
function open({ app = true, screen, w, h, saved = {} }) { // a phone: its screen, and the size the page is told
  const on = {}, timers = new Map(); let n = 0;
  const win = { innerWidth: w, innerHeight: h, gap: '0px', cls: new Set(), saved, size(w2, h2) { win.innerWidth = w2; win.innerHeight = h2; go(); on.resize && on.resize(); }, wait() { const t = [...timers.values()]; timers.clear(); t.forEach(f => f()); } };
  const g = {}; const go = () => { g.innerWidth = win.innerWidth; g.innerHeight = win.innerHeight; }; go();
  Object.assign(g, { navigator: { standalone: app }, screen: { width: screen[0], height: screen[1] },
    localStorage: { getItem: k => k in saved ? saved[k] : null, setItem: (k, v) => { saved[k] = v; }, removeItem: k => { delete saved[k]; } },
    document: { documentElement: { setAttribute() {}, classList: { add: c => win.cls.add(c) }, style: { setProperty: (k, v) => { assert.equal(k, '--gap'); win.gap = v; } } } },
    addEventListener: (t, f) => { on[t] = f; }, setTimeout: f => { timers.set(++n, f); return n; }, clearTimeout: i => timers.delete(i) });
  new Function('g', `with (g) { ${boot} }`)(g); return win;
}
const phones = { 'iPhone SE': [375, 667, 20], 'iPhone 13 mini': [375, 812, 50], 'iPhone 14': [390, 844, 47], 'iPhone 15 and 16': [393, 852, 59], 'iPhone 16 Pro': [402, 874, 62], 'iPhone 16 Pro Max': [440, 956, 62] };
for (const [name, [w, h, clock]] of Object.entries(phones)) {
  let p = open({ screen: [w, h], w, h: h - clock }); p.wait(); assert.equal(p.gap, clock + 'px', name); assert.ok(p.cls.has('ios-app'));
  p = open({ screen: [w, h], w, h: h - clock, saved: p.saved }); assert.equal(p.gap, clock + 'px', name + ', at once the next time');
  p = open({ screen: [w, h], w, h }); p.wait(); assert.equal(p.gap, '0px', name + ' that is told the truth');
  p = open({ screen: [w, h], w, h: h - clock }); assert.equal(p.gap, '0px'); p.size(w, h); p.wait(); assert.equal(p.gap, '0px', name + ' that iOS stretches by itself'); assert.deepEqual(p.saved, {});
}
console.log('ok every iPhone, short or not');
let p = open({ screen: [393, 852], w: 393, h: 793 }); p.wait(); p.size(852, 393); p.wait(); assert.equal(p.gap, '0px'); p.size(393, 793); p.wait(); assert.equal(p.gap, '59px'); console.log('ok turned sideways and back');
p = open({ screen: [393, 852], w: 393, h: 500 }); p.wait(); assert.equal(p.gap, '0px'); console.log('ok the keyboard is not a gap');
p = open({ screen: [820, 1180], w: 400, h: 1140 }); p.wait(); assert.equal(p.gap, '0px'); console.log('ok an iPad window beside another app');
p = open({ app: false, screen: [412, 915], w: 412, h: 860 }); p.wait(); assert.equal(p.gap, '0px'); assert.ok(!p.cls.size); console.log('ok Android, laptops and Safari tabs are left alone');
for (const [, sel, body] of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
  if (/position:fixed/.test(body) && /(^|[;\s])(bottom:0|inset:0)\s*(;|$)/.test(body)) assert.fail(`${sel.trim()} stops short on an iPhone: use bottom:calc(-1 * var(--gap))`);
  if (/(^|[;\s])height:[^;]*100d?vh/.test(body) && !/ios-app/.test(sel)) assert.fail(`${sel.trim()}: use var(--app-h), not 100vh or 100dvh`);
}
console.log('ok nothing in drop.css ends at a bare bottom:0');
