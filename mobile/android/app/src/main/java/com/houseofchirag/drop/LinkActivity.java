package com.houseofchirag.drop;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.widget.Toast;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** Takes "start" and "stop" from the page. Any website could open such a link, so one without our
 *  secret (see Share.secret) has to be confirmed here before anything is shared. */
public final class LinkActivity extends Activity {
  private final List<Share> asked = new ArrayList<>();
  private AlertDialog dialog;

  @Override protected void onCreate(Bundle b) { super.onCreate(b); take(getIntent()); }
  @Override protected void onNewIntent(Intent i) { super.onNewIntent(i); setIntent(i); if (dialog != null) dialog.dismiss(); take(i); }

  private void take(Intent i) {
    asked.clear();
    Uri u = i.getData();
    String d = u == null ? null : u.getQueryParameter("d");
    if (d == null || d.length() > 20_000) { finish(); return; }
    try {
      JSONObject o = new JSONObject(new String(Base64.getUrlDecoder().decode(d), StandardCharsets.UTF_8));
      if (o.optInt("v") != 1) { finish(); return; }
      if ("stop".equals(o.optString("a"))) { // (a share's id is only known to our page and the friend)
        JSONArray a = o.getJSONArray("sids"); String[] sids = new String[Math.min(a.length(), 50)];
        for (int n = 0; n < sids.length; n++) sids[n] = a.getString(n);
        ShareService.stop(this, sids); finish(); return;
      }
      if (!"start".equals(o.optString("a"))) { finish(); return; }
      JSONArray a = o.getJSONArray("shares");
      for (int n = 0; n < Math.min(a.length(), 20); n++) { Share s = Share.read(a.getJSONObject(n), o.optString("me")); if (s != null) asked.add(s); }
      if (asked.isEmpty()) { finish(); return; }
      boolean ours = MessageDigest.isEqual(o.optString("s").getBytes(StandardCharsets.UTF_8), Share.secret(this).getBytes(StandardCharsets.UTF_8));
      if (ours) permit(); else confirm();
    } catch (JSONException | IllegalArgumentException e) { finish(); }
  }

  private void confirm() {
    StringBuilder who = new StringBuilder(); long until = 0;
    for (Share s : asked) { who.append(who.length() > 0 ? ", " : "").append("\u201c").append(s.name).append("\u201d"); until = Math.max(until, s.until); }
    long min = Math.max(1, Math.round((until - System.currentTimeMillis()) / 60000.0));
    String time = min >= 90 ? Math.round(min / 60.0) + " hours" : min + (min == 1 ? " minute" : " minutes");
    dialog = new AlertDialog.Builder(this).setTitle("Share your live location?")
      .setMessage("A page asked to show " + who + " where you are " + (until >= Share.EVER ? "until you stop it" : "for " + time) + ", even with Drop closed.\n\nOnly say yes if you just tapped this in Drop yourself.")
      .setPositiveButton("Share", (x, w) -> permit()).setNegativeButton("Don\u2019t share", (x, w) -> refused()).setOnCancelListener(x -> refused()).show();
  }

  private void permit() {
    if (allowed()) { start(); return; }
    List<String> p = new ArrayList<>(List.of(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION));
    if (Build.VERSION.SDK_INT >= 33) p.add(Manifest.permission.POST_NOTIFICATIONS);
    requestPermissions(p.toArray(new String[0]), 1);
  }
  private boolean allowed() {
    return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
      || checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED;
  }
  @Override public void onRequestPermissionsResult(int code, String[] p, int[] r) {
    super.onRequestPermissionsResult(code, p, r);
    if (r.length == 0) return; // interrupted: asked again next time
    if (allowed()) start();
    else { Toast.makeText(this, "Drop needs your location to share it. Allow it in Settings > Apps > Drop.", Toast.LENGTH_LONG).show(); refused(); }
  }

  private void start() {
    synchronized (ShareService.handover) { ShareService.handover.addAll(asked); }
    startForegroundService(new Intent(this, ShareService.class).setAction(ShareService.START));
    finish(); // back to Drop
  }

  private void refused() { // tell the page, so it doesn't say it's sharing
    StringBuilder off = new StringBuilder();
    for (Share s : asked) off.append(off.length() > 0 ? "," : "").append(s.sid);
    startActivity(new Intent(this, MainActivity.class).putExtra("off", off.toString()).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP));
    finish();
  }
}
