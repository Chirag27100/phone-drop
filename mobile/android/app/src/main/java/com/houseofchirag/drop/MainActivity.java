package com.houseofchirag.drop;

import android.net.Uri;
import com.google.androidbrowserhelper.trusted.LauncherActivity;

/** Opens the real Drop, full screen in the phone's browser: same friends, files and notifications.
 *  The part after # never leaves the phone. It tells the page this app is here (and what was stopped). */
public final class MainActivity extends LauncherActivity {
  @Override protected Uri getLaunchingUrl() {
    String off = getIntent().getStringExtra("off");
    boolean ok = off != null && off.matches("[A-Za-z0-9_,-]{1,400}");
    return Uri.parse(BuildConfig.SITE + "/#app=android." + Share.secret(this) + (ok ? "&off=" + off : ""));
  }
}
