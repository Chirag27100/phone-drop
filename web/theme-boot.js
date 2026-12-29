// Runs before the page draws, so a chosen Light or Dark theme never flashes the other one first.
// 'auto' (or nothing saved) follows the phone's or laptop's own setting.
(function () {
  var t = 'auto';
  try { t = localStorage.getItem('drop-theme') || 'auto'; } catch (e) {}
  if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
})();

// Fit the real screen. On an iPhone, a web app on the home screen can be told its screen is shorter than
// it is, by the height of the clock area (WebKit bugs 254868, 301994 and 313800): a black strip under the bar.
//  - .ios-app lets drop.css ask for the full height; some iOS versions then stretch the app within a second.
//  - Others stay short but still draw below: --gap is what's missing, and drop.css moves the bar, the sheets
//    and the full-screen views down by it.
// Measured on each device, at each opening, turn and resize. 0 everywhere else, and once Apple fixes it.
(function () {
  if (navigator.standalone !== true) return; // only iPhones and iPads have it, and only from the home screen
  var root = document.documentElement, KEY = 'drop-gap', timer = 0;
  root.classList.add('ios-app');
  function missing() {
    var wide = innerWidth > innerHeight, a = screen.width, b = screen.height;
    if (Math.abs(innerWidth - (wide ? Math.max(a, b) : Math.min(a, b))) > 1) return 0; // an iPad window, not the whole screen
    var g = Math.round((wide ? Math.min(a, b) : Math.max(a, b)) - innerHeight);
    return g >= 20 && g <= 80 ? g : 0; // a clock area; anything bigger is the keyboard or another window
  }
  function set(g) { root.style.setProperty('--gap', g + 'px'); }
  function keep(v) { try { if (v) localStorage.setItem(KEY, '1'); else localStorage.removeItem(KEY); } catch (e) {} }
  function known() { try { return localStorage.getItem(KEY) === '1'; } catch (e) { return false; } }
  function fit() {
    var g = missing();
    clearTimeout(timer);
    if (!g || known()) set(g); // still short last time: no need to wait and see
    timer = setTimeout(function () { var n = missing(); set(n); keep(n); }, 1500); // time for iOS to stretch the app by itself
  }
  fit();
  addEventListener('resize', fit); addEventListener('orientationchange', fit); addEventListener('pageshow', fit);
})();
