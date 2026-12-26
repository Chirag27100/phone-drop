package com.houseofchirag.drop;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

/** Keeps the phone and Drop awake while files are moving, with a notification saying so */
public final class WorkService extends Service {
  private static final int ID = 2; private static boolean on; private static String text = "";
  private static WorkService self; // running, with its notification up
  private PowerManager.WakeLock cpu; private WifiManager.WifiLock wifi;

  static void show(Context c, String t) {
    text = t;
    if (on) { c.getSystemService(NotificationManager.class).notify(ID, note(c)); return; }
    try { c.startForegroundService(new Intent(c, WorkService.class)); on = true; } catch (RuntimeException e) { /* Drop is in the background: Android says no, and the transfer goes on as long as it can */ }
  }
  static void stop(Context c) { on = false; if (self != null) self.stopSelf(); } // still starting: onStartCommand ends it (stopping it before its notification is up would crash the app)

  private static Notification note(Context c) {
    NotificationChannel ch = new NotificationChannel("work", "Sending and receiving", NotificationManager.IMPORTANCE_LOW);
    c.getSystemService(NotificationManager.class).createNotificationChannel(ch);
    PendingIntent open = PendingIntent.getActivity(c, 3, new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE);
    Notification.Builder b = new Notification.Builder(c, "work").setSmallIcon(R.drawable.mark).setContentTitle(text.isEmpty() ? "Moving files" : text).setContentText("Keeps going when you leave Drop. Tap to open.")
      .setOngoing(true).setOnlyAlertOnce(true).setContentIntent(open).setCategory(Notification.CATEGORY_PROGRESS);
    if (Build.VERSION.SDK_INT >= 31) b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE); // or Android waits 10 seconds
    return b.build();
  }

  @Override public int onStartCommand(Intent i, int f, int id) {
    try { startForeground(ID, note(this), ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC); } catch (RuntimeException e) { on = false; stopSelf(); return START_NOT_STICKY; }
    self = this;
    if (!on || Host.get() == null) { on = false; stopForeground(STOP_FOREGROUND_REMOVE); stopSelf(); return START_NOT_STICKY; } // finished before we got here
    if (cpu == null) {
      cpu = getSystemService(PowerManager.class).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "drop:work"); cpu.acquire(6 * 3600_000L);
      wifi = getApplicationContext().getSystemService(WifiManager.class).createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "drop:work"); wifi.acquire();
    }
    return START_NOT_STICKY;
  }
  @Override public void onTimeout(int id, int type) { on = false; stopSelf(); } // Android's limit (6 hours a day)
  @Override public void onDestroy() { self = null; on = false; if (cpu != null && cpu.isHeld()) cpu.release(); if (wifi != null && wifi.isHeld()) wifi.release(); super.onDestroy(); }
  @Override public IBinder onBind(Intent i) { return null; }
}
