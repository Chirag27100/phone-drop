package com.houseofchirag.drop;

import android.app.Activity;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import androidx.annotation.NonNull;
import org.json.JSONException;
import org.json.JSONObject;
import org.unifiedpush.android.connector.FailedReason;
import org.unifiedpush.android.connector.PushService;
import org.unifiedpush.android.connector.UnifiedPush;
import org.unifiedpush.android.connector.data.PushEndpoint;
import org.unifiedpush.android.connector.data.PushMessage;
import org.unifiedpush.android.connector.keys.DefaultKeyManager;
import java.nio.charset.StandardCharsets;

/** Notifications with Drop closed. The site's server sends them exactly as it does to a browser:
 *  encrypted for this phone, through Android's push service. Main thread only. */
public final class Push extends PushService {
  static final String PERMISSION = "android.permission.POST_NOTIFICATIONS";
  interface Done { void done(JSONObject sub, String err); }
  private static Done waiting; private static String waitKey; private static final Handler h = new Handler(Looper.getMainLooper());

  static String state(Context c, Activity a) {
    if (c.getSystemService(NotificationManager.class).areNotificationsEnabled()) return "granted";
    boolean asked = Share.prefs(c).getBoolean("asked-" + PERMISSION, false);
    return Build.VERSION.SDK_INT >= 33 && (!asked || (a != null && a.shouldShowRequestPermissionRationale(PERMISSION))) ? "default" : "denied";
  }

  static JSONObject saved(Context c) { try { return new JSONObject(Share.prefs(c).getString("push", "{}")); } catch (JSONException e) { return new JSONObject(); } }

  static void on(Context c, String key, Done d) {
    JSONObject s = saved(c); if (s.has("endpoint") && key.equals(s.optString("key"))) { d.done(s, null); return; }
    if (waiting != null) answer(null, "Trying again.");
    waiting = d; waitKey = key;
    h.postDelayed(() -> { if (waiting == d) answer(null, "Android's push service didn't answer. It needs Google Play services and internet."); }, 25_000);
    try { UnifiedPush.saveDistributor(c, c.getPackageName()); UnifiedPush.register(c, "drop", null, key, new DefaultKeyManager(c)); } // our own built-in one: Android's push service
    catch (Exception e) { answer(null, "Couldn't reach Android's push service."); }
  }
  static void off(Context c) { Share.prefs(c).edit().remove("push").apply(); try { UnifiedPush.unregister(c, "drop", new DefaultKeyManager(c)); } catch (RuntimeException e) { /* wasn't on */ } }
  private static void answer(JSONObject s, String err) { Done d = waiting; waiting = null; if (d != null) d.done(s, err); }

  @Override public void onNewEndpoint(@NonNull PushEndpoint e, @NonNull String i) { h.post(() -> {
    if (e.getPubKeySet() == null) { answer(null, "This phone's push service is too old."); return; }
    try {
      JSONObject was = saved(this), s = new JSONObject().put("endpoint", e.getUrl()).put("p256dh", e.getPubKeySet().getPubKey()).put("auth", e.getPubKeySet().getAuth()).put("key", waitKey != null ? waitKey : was.optString("key"));
      Share.prefs(this).edit().putString("push", s.toString()).apply();
      if (waiting != null) answer(s, null); else if (Host.get() != null && !e.getUrl().equals(was.optString("endpoint"))) Host.get().push(); // Android gave us a new address: tell friends
    } catch (JSONException x) { answer(null, "Couldn't read the push address."); }
  }); }
  @Override public void onRegistrationFailed(@NonNull FailedReason r, @NonNull String i) { h.post(() -> answer(null, "Android's push service said no (" + r + ").")); }
  @Override public void onUnregistered(@NonNull String i) { h.post(() -> Share.prefs(this).edit().remove("push").apply()); }

  /** The same words as web/sw.js */
  @Override public void onMessage(@NonNull PushMessage m, @NonNull String i) {
    if (!m.getDecrypted()) return;
    try {
      JSONObject d = new JSONObject(new String(m.getContent(), StandardCharsets.UTF_8)); String from = d.optString("from"); int n = d.optInt("count");
      String name = new JSONObject(Share.prefs(this).getString("names", "{}")).optString(from, "A friend"), what = n > 0 ? n + (n == 1 ? " file" : " files") : "files", body;
      if (from.equals("test")) body = "Notifications work. Friends can now ping this device.";
      else switch (d.optString("k")) {
        case "resume": body = name + "\u2019s transfer with you is paused. Tap to open Drop and continue."; break;
        case "ready": body = name + " opened Drop and is ready for the " + what + " you queued. Tap to send them now."; break;
        case "react": body = name + " reacted to the files you sent. Tap to see."; break;
        case "ask": body = name + " is asking you for some files. Tap to choose them."; break;
        case "loc": body = name + " is sharing their location with you. Tap to see it."; break;
        case "": case "files": body = name + " wants to send you " + what + ". Tap to open Drop."; break;
        default: body = name + " has something for you. Tap to open Drop."; // a kind newer than this app
      }
      h.post(() -> show(this, "Drop", body, (d.optString("k").equals("loc") ? "drop-loc-" : "drop-") + from));
    } catch (JSONException e) { /* not one of ours */ }
  }

  static void show(Context c, String title, String body, String tag) {
    NotificationManager n = c.getSystemService(NotificationManager.class);
    n.createNotificationChannel(new NotificationChannel("friends", "Friends", NotificationManager.IMPORTANCE_HIGH));
    PendingIntent open = PendingIntent.getActivity(c, 4, new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE);
    n.notify(tag, 3, new Notification.Builder(c, "friends").setSmallIcon(R.drawable.mark).setContentTitle(title).setContentText(body).setStyle(new Notification.BigTextStyle().bigText(body)).setAutoCancel(true).setContentIntent(open).build());
  }
}
