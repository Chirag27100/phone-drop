package com.houseofchirag.drop;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.widget.FrameLayout;
import android.widget.Toast;
import java.util.ArrayList;
import java.util.List;

/** The screen Drop is shown on. The page itself lives in Host. */
public final class MainActivity extends Activity {
  private FrameLayout root; private ValueCallback<Uri[]> picking;
  private final List<Runnable> asked = new ArrayList<>(); private static final int PICK = 1, ASK = 100;

  @Override protected void onCreate(Bundle b) {
    super.onCreate(b);
    root = new FrameLayout(this); setContentView(root);
    if (Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);
    root.setOnApplyWindowInsetsListener((v, i) -> { // clear of the clock, the camera hole, the gesture bar and the keyboard
      if (Build.VERSION.SDK_INT >= 30) { Insets s = i.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime()); v.setPadding(s.left, s.top, s.right, s.bottom); return WindowInsets.CONSUMED; }
      return v.onApplyWindowInsets(i);
    });
    attach();
    if (b == null) take(getIntent());
  }
  private void attach() { Host h = Host.open(this); h.show(this); root.addView(h.web, new FrameLayout.LayoutParams(-1, -1)); }

  @Override protected void onNewIntent(Intent i) { super.onNewIntent(i); setIntent(i); take(i); }
  private void take(Intent i) {
    Host h = Host.open(this); String off = i.getStringExtra("off"), a = i.getAction();
    if (off != null && off.matches("[A-Za-z0-9_,-]{1,400}")) h.hash("#app=android." + Share.secret(this) + "&off=" + off); // sharing was stopped on its notification
    if (Intent.ACTION_VIEW.equals(a) && i.getData() != null && i.getData().getEncodedFragment() != null && !i.getData().getEncodedFragment().startsWith("app")) h.hash("#" + i.getData().getEncodedFragment()); // a Drop link
    if (Intent.ACTION_SEND.equals(a) || Intent.ACTION_SEND_MULTIPLE.equals(a)) {
      List<Uri> u = new ArrayList<>();
      if (i.getClipData() != null) for (int n = 0; n < i.getClipData().getItemCount(); n++) { Uri x = i.getClipData().getItemAt(n).getUri(); if (x != null) u.add(x); }
      if (u.isEmpty()) { Uri x = i.getParcelableExtra(Intent.EXTRA_STREAM); if (x != null) u.add(x); }
      u.removeIf(x -> !"content".equals(x.getScheme()) || (getPackageName() + ".files").equals(x.getAuthority())); // never our own private files
      CharSequence t = i.getCharSequenceExtra(Intent.EXTRA_TEXT);
      if (!u.isEmpty() || t != null) h.share(u, t == null ? null : t.toString().trim());
    }
  }

  @Override protected void onResume() { super.onResume(); Host h = Host.get(); if (h != null && h.screen == this) h.refresh(this); else attach(); }
  @Override protected void onDestroy() { root.removeAllViews(); Host h = Host.get(); if (h != null) h.hide(this); if (picking != null) picking.onReceiveValue(null); super.onDestroy(); }
  @Override public void onBackPressed() { Host h = Host.get(); if (h == null) { finish(); return; } h.web.evaluateJavascript("!!(window.__app && __app.back())", r -> { if (!"true".equals(r)) moveTaskToBack(true); }); }

  void theme(int color) {
    root.setBackgroundColor(color); getWindow().getDecorView().setBackgroundColor(color);
    if (Build.VERSION.SDK_INT < 35) { getWindow().setStatusBarColor(Build.VERSION.SDK_INT >= 30 ? Color.TRANSPARENT : color); getWindow().setNavigationBarColor(Build.VERSION.SDK_INT >= 30 ? Color.TRANSPARENT : color); }
    int f = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR; View d = getWindow().getDecorView();
    d.setSystemUiVisibility(Color.luminance(color) > 0.5 ? d.getSystemUiVisibility() | f : d.getSystemUiVisibility() & ~f);
  }
  void awake(boolean on) { if (on) getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON); else getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON); }

  // ---- choosing files
  void pick(ValueCallback<Uri[]> cb, WebChromeClient.FileChooserParams p) {
    if (picking != null) picking.onReceiveValue(null);
    picking = cb;
    Intent i = new Intent(Intent.ACTION_GET_CONTENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, p.getMode() == WebChromeClient.FileChooserParams.MODE_OPEN_MULTIPLE);
    List<String> types = new ArrayList<>(); for (String t : p.getAcceptTypes()) for (String x : t.split(",")) if (x.trim().matches("[\\w.+-]+/[\\w.+*-]+")) types.add(x.trim());
    if (types.size() == 1) i.setType(types.get(0)); else if (types.size() > 1) i.putExtra(Intent.EXTRA_MIME_TYPES, types.toArray(new String[0]));
    try { startActivityForResult(i, PICK); } catch (ActivityNotFoundException e) { picking = null; cb.onReceiveValue(null); Toast.makeText(this, "No app here can choose files.", Toast.LENGTH_LONG).show(); }
  }
  @Override protected void onActivityResult(int code, int res, Intent d) {
    super.onActivityResult(code, res, d); if (code != PICK || picking == null) return;
    List<Uri> u = new ArrayList<>();
    if (res == RESULT_OK && d != null) { if (d.getClipData() != null) for (int n = 0; n < d.getClipData().getItemCount(); n++) u.add(d.getClipData().getItemAt(n).getUri()); else if (d.getData() != null) u.add(d.getData()); }
    ValueCallback<Uri[]> cb = picking; picking = null; cb.onReceiveValue(u.isEmpty() ? null : u.toArray(new Uri[0]));
  }

  // ---- asking for the camera, microphone, location, notifications
  static boolean has(Context c, String p) { return c.checkSelfPermission(p) == PackageManager.PERMISSION_GRANTED; }
  void ask(String[] p, Runnable then) {
    boolean all = true; for (String x : p) all &= has(this, x) || (x.equals(Push.PERMISSION) && Build.VERSION.SDK_INT < 33);
    if (all) { then.run(); return; }
    asked.add(then); requestPermissions(p, ASK + asked.size() - 1);
  }
  @Override public void onRequestPermissionsResult(int code, String[] p, int[] r) {
    super.onRequestPermissionsResult(code, p, r);
    for (String x : p) Share.prefs(this).edit().putBoolean("asked-" + x, true).apply();
    int n = code - ASK; if (n >= 0 && n < asked.size() && asked.get(n) != null) { Runnable t = asked.get(n); asked.set(n, null); t.run(); }
  }
}
