package com.houseofchirag.drop;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;
import androidx.browser.customtabs.CustomTabsCallback;
import androidx.browser.trusted.TrustedWebActivityIntentBuilder;
import com.google.androidbrowserhelper.trusted.TwaLauncher;

/** Opens the real Drop, full screen in the phone's browser: same friends, files and notifications.
 *  The part after # never leaves the phone. It tells the page this app is here (and what was stopped).
 *  (Not the library's LauncherActivity: that one quits when Drop is already open, so "Stop" on the
 *  notification would leave a blank screen and a page that still says it's sharing.) */
public final class MainActivity extends Activity {
  private final Handler h = new Handler(Looper.getMainLooper());
  private TwaLauncher twa;
  private boolean opened;

  @Override protected void onCreate(Bundle b) {
    super.onCreate(b);
    if (b != null && b.getBoolean("opened")) { finish(); return; } // Drop was closed, and Android brought us back
    String off = getIntent().getStringExtra("off");
    boolean ok = off != null && off.matches("[A-Za-z0-9_,-]{1,400}");
    Uri url = Uri.parse(BuildConfig.SITE + "/#app=android." + Share.secret(this) + (ok ? "&off=" + off : ""));
    h.postDelayed(() -> plain(url), 6000); // the browser never answered: open it the ordinary way
    try {
      twa = new TwaLauncher(this);
      twa.launch(new TrustedWebActivityIntentBuilder(url), new CustomTabsCallback() {}, null, this::done, TwaLauncher.CCT_FALLBACK_STRATEGY);
    } catch (RuntimeException e) { plain(url); }
  }

  private void done() { opened = true; h.removeCallbacksAndMessages(null); }

  private void plain(Uri url) {
    if (opened || isFinishing()) return;
    done();
    try { startActivity(new Intent(Intent.ACTION_VIEW, url).addCategory(Intent.CATEGORY_BROWSABLE)); }
    catch (ActivityNotFoundException e) { Toast.makeText(this, "Drop needs a browser: install or turn on Chrome.", Toast.LENGTH_LONG).show(); }
    finish();
  }

  @Override protected void onRestart() { super.onRestart(); if (opened) finish(); } // back from Drop: nothing to show here
  @Override protected void onSaveInstanceState(Bundle b) { super.onSaveInstanceState(b); b.putBoolean("opened", opened); }
  @Override protected void onDestroy() { h.removeCallbacksAndMessages(null); if (twa != null) twa.destroy(); super.onDestroy(); }
}
