// Tests for the camera code in web/drop.js that runs without a browser:
//  - pageFind (live page edges for the document scanner) on synthetic photos of a page: different
//    tables, light, shadows, clutter, tilt, plus scenes with no page at all, and its speed
//  - the QR code read from a picture ("Scan from a photo") with jsQR, on a Drop-style code
//    (round dots, a logo in the middle), as a screenshot and as a photo of a screen.
// Run: node tools/test-camera.mjs
import { readFileSync } from 'node:fs';

const here = new URL('.', import.meta.url);
const src = readFileSync(new URL('../web/drop.js', here), 'utf8');
const pure = src.slice(src.indexOf('// [cam-pure:start]'), src.indexOf('// [cam-pure:end]'));
if (!pure) throw new Error('no [cam-pure] section in drop.js');
// (run natively, not in a vm context: there every Math.x lookup is slow and the timings mean nothing)
const order = src.slice(src.indexOf('function s2Order('), src.indexOf('function s2Straighten('));
const { pageFind, pageSame, camMotion, qrFromPixels } = new Function(order + pure + '\nreturn { pageFind, pageSame, camMotion, qrFromPixels };')();

let fails = 0;
const ok = (cond, what) => { console.log((cond ? '  ok   ' : '  FAIL ') + what); if (!cond) fails++; };

// ---- a tiny deterministic random
let seed = 7;
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
const gauss = () => { let s = 0; for (let i = 0; i < 6; i++) s += rnd(); return s - 3; };

const inPoly = (P, x, y) => { let c = false; for (let i = 0, j = 3; i < 4; j = i++) {
  if ((P[i].y > y) !== (P[j].y > y) && x < (P[j].x - P[i].x) * (y - P[i].y) / (P[j].y - P[i].y) + P[i].x) c = !c; } return c; };

// A photo of a page: table (flat, textured or wood-like), the page (with lines of "text"), light from
// one side, sensor noise, and optional clutter (a pen, the table's edge)
function scene({ W = 480, H = 360, P, bg = 70, page = 225, tex = 10, shadow = 0, noise = 4, clutter = 0, text = true, wood = false }) {
  const g = new Uint8Array(W * H);
  const sticks = [];
  for (let k = 0; k < clutter; k++) sticks.push({ x0: rnd() * W, y0: rnd() * H, a: rnd() * Math.PI, len: 40 + rnd() * 120, w: 3 + rnd() * 5, v: rnd() < 0.5 ? 20 : 240 });
  const tx = [];
  if (text) for (let r = 0; r < 14; r++) tx.push({ v: 0.12 + r * 0.055, len: 0.4 + rnd() * 0.45 });
  // a point inside the page as (u, v) in 0..1, by inverting the bilinear map approximately (fine for text)
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    let v = bg + tex * Math.sin(x * 0.21 + y * 0.05) * Math.cos(y * 0.13) + (wood ? 18 * Math.sin(y * 0.09 + Math.sin(x * 0.02) * 3) : 0);
    for (const s of sticks) { const dx = x - s.x0, dy = y - s.y0, along = dx * Math.cos(s.a) + dy * Math.sin(s.a), across = -dx * Math.sin(s.a) + dy * Math.cos(s.a);
      if (along > 0 && along < s.len && Math.abs(across) < s.w) v = s.v; }
    // page, 2x2 supersampled for a soft edge
    let cover = 0;
    for (const [sx, sy] of [[0.25, 0.25], [0.75, 0.25], [0.25, 0.75], [0.75, 0.75]]) if (inPoly(P, x + sx, y + sy)) cover++;
    if (cover) {
      let pv = page;
      if (text) { // u, v from the two side vectors (approximate)
        const u = ((x - P[0].x) * (P[1].x - P[0].x) + (y - P[0].y) * (P[1].y - P[0].y)) / ((P[1].x - P[0].x) ** 2 + (P[1].y - P[0].y) ** 2);
        const w = ((x - P[0].x) * (P[3].x - P[0].x) + (y - P[0].y) * (P[3].y - P[0].y)) / ((P[3].x - P[0].x) ** 2 + (P[3].y - P[0].y) ** 2);
        for (const t of tx) if (Math.abs(w - t.v) < 0.012 && u > 0.1 && u < 0.1 + t.len && Math.sin(u * 180) > -0.3) pv = 60;
      }
      v = v * (1 - cover / 4) + pv * cover / 4;
    }
    v *= 1 - shadow * (x / W); // light from the left
    v += gauss() * noise;
    g[y * W + x] = v < 0 ? 0 : v > 255 ? 255 : v;
  }
  return { g, W, H };
}
const quad = (W, H, inset, jit) => [
  { x: W * inset + (rnd() - 0.5) * jit * W, y: H * inset + (rnd() - 0.5) * jit * H },
  { x: W * (1 - inset) + (rnd() - 0.5) * jit * W, y: H * inset + (rnd() - 0.5) * jit * H },
  { x: W * (1 - inset) + (rnd() - 0.5) * jit * W, y: H * (1 - inset) + (rnd() - 0.5) * jit * H },
  { x: W * inset + (rnd() - 0.5) * jit * W, y: H * (1 - inset) + (rnd() - 0.5) * jit * H },
];
const err = (found, P, W, H) => Math.max(...found.map((p, k) => Math.hypot(p.x + 0.5 - P[k].x, p.y + 0.5 - P[k].y))) / Math.hypot(W, H);

console.log('pageFind: pages it should find (corner error as a share of the diagonal)');
const cases = [
  ['white page on a dark table', { bg: 60, page: 225 }],
  ['page on a grey textured table', { bg: 120, page: 230, tex: 18 }],
  ['page on a light table (low contrast)', { bg: 175, page: 228, tex: 6 }],
  ['page on wood', { bg: 110, page: 225, wood: true }],
  ['strong light from one side', { bg: 70, page: 230, shadow: 0.55 }],
  ['clutter: pens and objects round it', { bg: 80, page: 225, clutter: 6 }],
  ['noisy (dim room)', { bg: 60, page: 190, noise: 12 }],
  ['dark card on a white desk', { bg: 230, page: 50, text: false }],
  ['portrait framing', { W: 270, H: 360, bg: 70, page: 225 }],
  ['small page, far away', { bg: 70, page: 225, inset: 0.28 }],
  ['big page, close up', { bg: 70, page: 225, inset: 0.06, jit: 0.06 }],
  ['strong tilt', { bg: 70, page: 225, jit: 0.3 }],
];
const times = [];
for (const [name, o] of cases) {
  for (let rep = 0; rep < 3; rep++) {
    const W = o.W || 480, H = o.H || 360;
    const P = quad(W, H, o.inset ?? 0.14, o.jit ?? 0.14);
    const s = scene({ ...o, W, H, P });
    const t0 = performance.now(); const r = pageFind(s.g, s.W, s.H); times.push([W * H, performance.now() - t0]);
    const e = r ? err(r.pts, P, W, H) : 1;
    ok(r && e < 0.025, `${name} #${rep + 1}: ${r ? `error ${(e * 100).toFixed(1)}%, score ${r.score.toFixed(2)}` : 'not found'}`);
  }
}

console.log('pageFind: scenes with no page (should find nothing)');
for (const [name, o] of [
  ['bare textured table', { bg: 110, tex: 20 }], ['wood', { bg: 110, wood: true }], ['clutter only', { bg: 90, clutter: 8 }],
  ['dark noise', { bg: 30, noise: 10, tex: 4 }],
]) {
  for (let rep = 0; rep < 2; rep++) {
    const s = scene({ ...o, P: [{ x: -9, y: -9 }, { x: -8, y: -9 }, { x: -8, y: -8 }, { x: -9, y: -8 }] });
    const r = pageFind(s.g, s.W, s.H);
    ok(!r, `${name} #${rep + 1}: ${r ? `found a "page", score ${r.score.toFixed(2)}` : 'nothing'}`);
  }
}

console.log('pageFind: speed (live view analyses about 240 x 180)');
{
  const P = quad(240, 180, 0.14, 0.14), s = scene({ W: 240, H: 180, P, bg: 80, page: 225, clutter: 3 });
  for (let i = 0; i < 5; i++) pageFind(s.g, s.W, s.H);
  const t0 = performance.now(), n = 30; for (let i = 0; i < n; i++) pageFind(s.g, s.W, s.H);
  const ms = (performance.now() - t0) / n;
  ok(ms < 15, `${ms.toFixed(1)} ms a frame on this computer (a mid-range phone is about 3 to 5 times slower)`);
}

console.log('pageSame / camMotion');
{
  const a = [{ x: .1, y: .1 }, { x: .9, y: .1 }, { x: .9, y: .9 }, { x: .1, y: .9 }];
  ok(pageSame(a, a.map(p => ({ x: p.x + 0.005, y: p.y })), 0.02), 'a page that moved 0.5% is the same page');
  ok(!pageSame(a, a.map(p => ({ x: p.x + 0.05, y: p.y })), 0.02), 'a page that moved 5% is not');
  const g1 = new Uint8Array(1000).map((_, i) => i % 255), g2 = g1.map(v => v + 1), g3 = g1.map((v, i) => (i * 7) % 255);
  ok(camMotion(g1, g2) < 2 && camMotion(g1, g3) > 30, 'still vs moving frames');
}

// ---- QR from a picture
console.log('QR from a picture (jsQR, as "Scan from a photo" uses it)');
{
  const jsqrSrc = readFileSync(new URL('../web/vendor/jsQR-1.4.0.js', here), 'utf8');
  const qrSrc = readFileSync(new URL('../web/vendor/qrcode-1.4.4.min.js', here), 'utf8');
  const load = (code, name) => { const m = { exports: {} }, w = {}; const v = new Function('module', 'exports', 'window', 'self', code + `\nreturn typeof ${name} !== 'undefined' ? ${name} : null;`)(m, m.exports, w, w);
    return [v, m.exports, m.exports.default, w[name]].find(f => typeof f === 'function'); };
  const jsQR = load(jsqrSrc, 'jsQR'), qrcode = load(qrSrc, 'qrcode');
  ok(typeof jsQR === 'function' && typeof qrcode === 'function', 'jsQR and the QR maker load');
  const text = 'https://drop.houseofchirag.com/#add=abc123DEF456ghi789&n=Chirag%27s%20iPhone&k=BKx9QzT1vU2wX3yZ4aB5cD6eF7gH8iJ9kL0mN1oP2qR3sT4uV5wX6yZ7';
  // Drop's own style: round dots, rounded eyes, the middle cleared for the logo (like qrSvg)
  function dropCode(px, pad) {
    const qr = qrcode(0, 'Q'); qr.addData(text); qr.make();
    const n = qr.getModuleCount(), size = (n + 2 * pad) * px, rgba = new Uint8ClampedArray(size * size * 4).fill(255);
    const L = Math.round(n * 0.18) | 1, lo = (n - L) / 2, mid = (r, c) => r >= lo - 0.5 && r < lo + L - 0.5 && c >= lo - 0.5 && c < lo + L - 0.5;
    const finder = (r, c) => (r < 7 && c < 7) || (r < 7 && c >= n - 7) || (r >= n - 7 && c < 7);
    for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
      const c = x / px - pad, r = y / px - pad, ci = Math.floor(c), ri = Math.floor(r);
      if (ci < 0 || ri < 0 || ci >= n || ri >= n) continue;
      let dark = false;
      if (finder(ri, ci)) dark = qr.isDark(ri, ci);
      else if (mid(ri, ci)) { dark = true; } // the purple logo square: reads as dark-ish
      else if (qr.isDark(ri, ci)) dark = Math.hypot(c - ci - 0.5, r - ri - 0.5) < 0.43;
      if (dark) { const j = (y * size + x) * 4; rgba[j] = rgba[j + 1] = rgba[j + 2] = mid(ri, ci) ? 110 : 20; }
    }
    return { rgba, size };
  }
  const shot = dropCode(8, 4);
  // a "screenshot": the code small in a big white-ish phone screen
  const SW = 1170, SH = 2532, scr = new Uint8ClampedArray(SW * SH * 4).fill(245);
  const ox = (SW - shot.size) >> 1, oy = 900;
  for (let y = 0; y < shot.size; y++) for (let x = 0; x < shot.size; x++) { const s = (y * shot.size + x) * 4, d = ((y + oy) * SW + x + ox) * 4; scr[d] = shot.rgba[s]; scr[d + 1] = shot.rgba[s + 1]; scr[d + 2] = shot.rgba[s + 2]; }
  let t0 = performance.now(), got = qrFromPixels(jsQR, scr, SW, SH);
  ok(got === text, `a screenshot (1170 x 2532, code ${shot.size} px): ${got ? 'read' : 'not read'} in ${(performance.now() - t0).toFixed(0)} ms`);
  // a photo of another phone's screen: darker, lower contrast, noisy, light-on-dark around it
  const PW = 1600, PH = 1200, ph = new Uint8ClampedArray(PW * PH * 4);
  const sc = 0.55, pox = 500, poy = 300;
  for (let y = 0; y < PH; y++) for (let x = 0; x < PW; x++) {
    const sx = Math.floor((x - pox) / sc), sy = Math.floor((y - poy) / sc);
    let v = 35;
    if (sx >= 0 && sy >= 0 && sx < shot.size && sy < shot.size) v = 60 + shot.rgba[(sy * shot.size + sx) * 4] * 0.65;
    v += gauss() * 6;
    const j = (y * PW + x) * 4; ph[j] = ph[j + 1] = ph[j + 2] = v; ph[j + 3] = 255;
  }
  t0 = performance.now(); got = qrFromPixels(jsQR, ph, PW, PH);
  ok(got === text, `a photo of a screen (1600 x 1200): ${got ? 'read' : 'not read'} in ${(performance.now() - t0).toFixed(0)} ms`);
  let read = 0, n = 0; const missed = [];
  for (let px = 4; px <= 16; px++) for (const pad of [1, 4]) { const c = dropCode(px, pad); n++; if (qrFromPixels(jsQR, c.rgba, c.size, c.size) === text) read++; else missed.push(`${c.size}px`); }
  ok(read === n, `cropped codes, 4 to 16 px a dot: ${read} of ${n} read ${missed.join(' ')}`);
  const blank = new Uint8ClampedArray(800 * 600 * 4).fill(128);
  ok(qrFromPixels(jsQR, blank, 800, 600) === null, 'a picture with no code: nothing');
}

console.log(fails ? `\n${fails} failed` : '\nall passed');
process.exit(fails ? 1 : 0);
