package com.houseofchirag.drop;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import okhttp3.Call;
import okhttp3.Callback;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import org.json.JSONException;
import org.json.JSONObject;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** Sends our position to the friends we chose, with Drop closed, until the time is up or Stop is
 *  tapped. Its notification shows the whole time. The rules (how often, how far) match LOC in web/drop.js. */
public final class ShareService extends Service implements LocationListener {
  static final String START = "start", STOP = "stop", STOP_ALL = "stopAll";
  private static final long GAP = 3000, HEARTBEAT = 20_000, NOTE_GAP = 120_000, STILL = 120_000;
  private static final int NOTE_ID = 1;

  /** Shares handed over by LinkActivity (same process), so keys never travel in an Intent */
  static final List<Share> handover = new ArrayList<>();

  private final Map<String, Share> shares = new LinkedHashMap<>(); // by sid
  private final OkHttpClient http = new OkHttpClient.Builder().connectTimeout(15, TimeUnit.SECONDS).readTimeout(0, TimeUnit.SECONDS).build();
  private final OkHttpClient api = http.newBuilder().readTimeout(20, TimeUnit.SECONDS).build();
  private HandlerThread thread; private Handler h; private Relay relay; private PowerManager.WakeLock awake;
  private LocationManager lm; private Location fix, anchor; private long anchorAt; private boolean listening, fast = true;
  private int pending; // goodbyes still on their way
  private ConnectivityManager.NetworkCallback net;

  @Override public void onCreate() {
    super.onCreate();
    thread = new HandlerThread("share"); thread.start(); h = new Handler(thread.getLooper());
    lm = getSystemService(LocationManager.class);
    awake = getSystemService(PowerManager.class).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "drop:share");
    awake.setReferenceCounted(false);
    NotificationChannel c = new NotificationChannel("share", "Sharing your location", NotificationManager.IMPORTANCE_LOW);
    c.setDescription("Shows while a friend can see where you are");
    getSystemService(NotificationManager.class).createNotificationChannel(c);
    relay = new Relay(http, BuildConfig.RELAY, "pr-drop-app-" + UUID.randomUUID().toString().substring(0, 8), h, () -> {
      for (Share s : shares.values()) if (fix != null) send(s); // back online: where we are now
    });
    net = new ConnectivityManager.NetworkCallback() { @Override public void onAvailable(Network n) { h.post(() -> relay.nudge()); } };
    getSystemService(ConnectivityManager.class).registerDefaultNetworkCallback(net);
  }

  @Override public int onStartCommand(Intent i, int flags, int id) {
    String a = i == null ? null : i.getAction();
    List<Share> add = new ArrayList<>();
    if (START.equals(a)) synchronized (handover) { add.addAll(handover); handover.clear(); }
    if (!STOP.equals(a) && !STOP_ALL.equals(a)) {
      try { // must be up at once: Android ends a service that starts without its notification
        Notification n = notification(add.isEmpty() ? Share.load(this) : add);
        if (Build.VERSION.SDK_INT >= 29) startForeground(NOTE_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION); else startForeground(NOTE_ID, n);
      } catch (RuntimeException e) { stopSelf(); return START_NOT_STICKY; } // not allowed to carry on in the background
    }
    String[] sids = i == null ? null : i.getStringArrayExtra("sids");
    h.post(() -> {
      if (shares.isEmpty()) for (Share s : Share.load(this)) shares.put(s.sid, s); // restarted by Android
      for (Share s : add) {
        shares.values().removeIf(o -> o.to.equals(s.to) && o.me.equals(s.me)); // the same friend again: a new end time
        shares.put(s.sid, s);
      }
      if (STOP_ALL.equals(a)) for (Share s : new ArrayList<>(shares.values())) end(s, true);
      if (STOP.equals(a) && sids != null) for (String sid : sids) { Share s = shares.get(sid); if (s != null) end(s, true); }
      Share.save(this, shares.values());
      if (!shares.isEmpty()) {
        relay.open(); listen(); show();
        for (Share s : shares.values()) if (!s.sent) { if (fix != null) send(s); note(s); } // "started", the position follows
        h.removeCallbacks(tick); h.postDelayed(tick, 5000);
      }
      finishIfDone();
    });
    return START_STICKY;
  }

  // ---- where we are
  private void listen() {
    if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED
      && checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) != PackageManager.PERMISSION_GRANTED) { for (Share s : new ArrayList<>(shares.values())) end(s, true); return; }
    long last = 0; for (Share s : shares.values()) last = Math.max(last, s.until);
    awake.acquire(Math.max(1000, last - System.currentTimeMillis() + 60_000)); // or the phone naps between positions
    listening = true;
    long every = fast ? GAP : 15_000;
    Looper loop = thread.getLooper();
    lm.removeUpdates(this);
    List<String> all = lm.getAllProviders();
    boolean fused = Build.VERSION.SDK_INT >= 31 && all.contains(LocationManager.FUSED_PROVIDER);
    for (String p : new String[] { fused ? LocationManager.FUSED_PROVIDER : LocationManager.NETWORK_PROVIDER, LocationManager.GPS_PROVIDER })
      if (all.contains(p)) try { lm.requestLocationUpdates(p, every, 0, this, loop); } catch (SecurityException | IllegalArgumentException e) { /* only approximate allowed: the other one works */ }
  }

  @Override public void onLocationChanged(Location l) {
    long now = System.currentTimeMillis();
    // two sources: don't let a rough one replace a sharp one that's still fresh
    if (fix != null && now - at(fix) < 10_000 && l.getAccuracy() > fix.getAccuracy() * 1.5 + 10) return;
    fix = l;
    // standing still for two minutes: look less often; moving again: back to every 3 seconds
    if (anchor == null || l.distanceTo(anchor) > Math.max(15, Math.min(l.getAccuracy(), 60))) { anchor = l; anchorAt = now; if (!fast) { fast = true; listen(); } }
    else if (fast && now - anchorAt > STILL) { fast = false; listen(); }
    for (Share s : shares.values()) if (due(s, l, now)) send(s);
  }
  @Override public void onProviderEnabled(String p) {}
  @Override public void onProviderDisabled(String p) {}
  @Override public void onStatusChanged(String p, int s, Bundle b) {} // (called on older Androids)

  private static long at(Location l) { return Math.min(l.getTime(), System.currentTimeMillis()); }

  private static boolean due(Share s, Location l, long now) {
    if (!s.sent) return true;
    long gap = now - s.sentAt;
    if (gap >= HEARTBEAT) return true;
    if (gap < GAP - 300) return false;
    float[] d = new float[1]; Location.distanceBetween(s.lat, s.lon, l.getLatitude(), l.getLongitude(), d);
    return d[0] >= Math.max(8, Math.min(l.getAccuracy(), 60)) || l.getAccuracy() < s.acc / 2;
  }

  private JSONObject where(Share s) throws JSONException {
    JSONObject o = new JSONObject().put("sid", s.sid).put("until", s.tell());
    if (s.ever()) o.put("ever", true);
    if (fix != null) o.put("lat", Math.round(fix.getLatitude() * 1e6) / 1e6).put("lon", Math.round(fix.getLongitude() * 1e6) / 1e6)
      .put("acc", Math.round(Math.min(fix.getAccuracy(), 1e5f))).put("at", at(fix));
    return o;
  }

  private void send(Share s) {
    try {
      if (relay.publish("pr-drop/v1/" + s.to, Seal.seal(s, where(s).put("t", "loc")).toString())) {
        s.sent = true; s.sentAt = System.currentTimeMillis(); s.lat = fix.getLatitude(); s.lon = fix.getLongitude(); s.acc = fix.getAccuracy();
      }
    } catch (GeneralSecurityException | JSONException e) { /* next time */ }
    if (System.currentTimeMillis() - s.noteAt >= NOTE_GAP || s.noteAt == 0) note(s);
  }

  /** For when their Drop is closed: the latest position waits for them, encrypted, in the mailbox */
  private void note(Share s) {
    if (fix == null) return;
    s.noteAt = System.currentTimeMillis();
    try { post(s, new JSONObject().put("t", "locnote").put("loc", where(s)), 1); } catch (JSONException e) { /* next time */ }
  }

  private void post(Share s, JSONObject msg, int tries) {
    try {
      JSONObject body = new JSONObject().put("to", s.to).put("from", s.me).put("slot", "loc").put("env", Seal.seal(s, msg));
      Request r = new Request.Builder().url(BuildConfig.SITE + "/api/mailbox").post(RequestBody.create(body.toString(), MediaType.get("application/json"))).build();
      boolean bye = msg.isNull("loc");
      if (bye) pending++;
      api.newCall(r).enqueue(new Callback() {
        @Override public void onResponse(Call c, Response res) { boolean ok = res.isSuccessful(); res.close(); done(ok); }
        @Override public void onFailure(Call c, IOException e) { done(false); }
        void done(boolean ok) { h.post(() -> {
          if (bye) pending--;
          if (!ok && tries > 1) { if (bye) pending++; h.postDelayed(() -> { if (bye) pending--; post(s, msg, tries - 1); }, 3000); }
          finishIfDone();
        }); }
      });
    } catch (GeneralSecurityException | JSONException e) { finishIfDone(); }
  }

  // ---- the end: time's up, or stopped
  private void end(Share s, boolean tell) {
    shares.remove(s.sid); Share.save(this, shares.values());
    if (tell) bye(s, 10);
    try { post(s, new JSONObject().put("t", "locnote").put("loc", JSONObject.NULL), 6); } catch (JSONException e) { /* the page clears it too */ }
    if (shares.isEmpty() && listening) { lm.removeUpdates(this); listening = false; fix = null; anchor = null; fast = true; }
    if (!shares.isEmpty()) show();
  }

  private void bye(Share s, int tries) {
    pending++;
    boolean ok = false;
    try { ok = relay.publish("pr-drop/v1/" + s.to, Seal.seal(s, new JSONObject().put("t", "locStop").put("sid", s.sid)).toString()); } catch (GeneralSecurityException | JSONException e) { tries = 0; }
    int left = tries - 1;
    h.postDelayed(() -> { pending--; finishIfDone(); }, ok ? 1000 : 3000); // a moment for it to leave
    if (!ok && left > 0) { relay.open(); pending++; h.postDelayed(() -> { pending--; bye(s, left); }, 2000); }
  }

  private final Runnable tick = new Runnable() { public void run() {
    long now = System.currentTimeMillis();
    for (Share s : new ArrayList<>(shares.values())) if (s.until <= now) end(s, true);
    for (Share s : shares.values()) if (fix != null && (!s.sent || now - s.sentAt >= HEARTBEAT)) send(s);
    if (!shares.isEmpty()) h.postDelayed(this, 5000);
    finishIfDone();
  } };

  private void finishIfDone() {
    if (!shares.isEmpty() || pending > 0) return;
    stopForeground(STOP_FOREGROUND_REMOVE); stopSelf();
  }

  // ---- the notification
  private void show() { getSystemService(NotificationManager.class).notify(NOTE_ID, notification(shares.values())); }

  private Notification notification(Iterable<Share> all) {
    StringBuilder who = new StringBuilder(); long until = Long.MAX_VALUE; int n = 0;
    for (Share s : all) { if (n++ > 0) who.append(", "); who.append(s.name); until = Math.min(until, s.until); }
    int f = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;
    PendingIntent open = PendingIntent.getActivity(this, 1, new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), f);
    PendingIntent stop = PendingIntent.getActivity(this, 2, new Intent(this, StopActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), f);
    Notification.Builder b = new Notification.Builder(this, "share").setSmallIcon(R.drawable.pin).setOngoing(true).setOnlyAlertOnce(true)
      .setContentTitle(n == 0 ? "Sharing your location" : who + " can see your location")
      .setContentText(n == 0 ? "" : "Until " + (until >= Share.EVER ? "you stop it" : DateFormat.getTimeInstance(DateFormat.SHORT).format(new Date(until))) + ", even with Drop closed")
      .setCategory(Notification.CATEGORY_SERVICE).setContentIntent(open)
      .addAction(new Notification.Action.Builder(Icon.createWithResource(this, R.drawable.pin), "Stop sharing", stop).build());
    if (Build.VERSION.SDK_INT >= 31) b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
    return b.build();
  }

  @Override public void onDestroy() {
    lm.removeUpdates(this);
    try { getSystemService(ConnectivityManager.class).unregisterNetworkCallback(net); } catch (IllegalArgumentException e) { /* already gone */ }
    h.post(() -> { h.removeCallbacksAndMessages(null); relay.close(); thread.quitSafely(); });
    if (awake.isHeld()) awake.release();
    super.onDestroy();
  }
  @Override public IBinder onBind(Intent i) { return null; }

  static void stop(Context c, String[] sids) {
    if (Share.load(c).isEmpty()) return;
    c.startService(new Intent(c, ShareService.class).setAction(sids == null ? STOP_ALL : STOP).putExtra("sids", sids));
  }
}
