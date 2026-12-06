// Runs before the page draws, so a chosen Light or Dark theme never flashes the other one first.
// 'auto' (or nothing saved) follows the phone's or laptop's own setting.
(function () {
  var t = 'auto';
  try { t = localStorage.getItem('drop-theme') || 'auto'; } catch (e) {}
  if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
})();
