package com.houseofchirag.drop;

import android.os.Handler;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/** The little of MQTT 3.1.1 over WebSocket this needs: connect, publish (QoS 0), keep-alive, reconnect.
 *  Everything runs on the service's one thread. */
final class Relay {
  private final OkHttpClient http; private final String url, id; private final Handler h; private final Runnable onUp;
  private WebSocket ws; private boolean up, ended; private long lastIn; private int wait = 2000;

  Relay(OkHttpClient http, String url, String id, Handler h, Runnable onUp) { this.http = http; this.url = url; this.id = id; this.h = h; this.onUp = onUp; }

  private final Runnable open = this::open;
  private final Runnable ping = new Runnable() { public void run() {
    if (ws == null) return;
    if (System.currentTimeMillis() - lastIn > 50_000) { lost(ws); return; } // gone quiet: a new network, probably
    ws.send(ByteString.of((byte) 0xc0, (byte) 0));
    h.postDelayed(this, 20_000);
  } };

  boolean up() { return up; }

  void open() {
    if (ended || ws != null) return;
    lastIn = System.currentTimeMillis();
    ws = http.newWebSocket(new Request.Builder().url(url).header("Sec-WebSocket-Protocol", "mqtt").build(), new WebSocketListener() {
      @Override public void onOpen(WebSocket w, Response r) { h.post(() -> {
        if (w != ws) return;
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        str(b, "MQTT"); b.write(4); b.write(2); b.write(0); b.write(60); str(b, id);
        w.send(packet(0x10, b.toByteArray()));
      }); }
      @Override public void onMessage(WebSocket w, ByteString m) { h.post(() -> {
        if (w != ws) return;
        lastIn = System.currentTimeMillis();
        if (!up && m.size() >= 4 && (m.getByte(0) & 0xf0) == 0x20) { // CONNACK
          if (m.getByte(3) != 0) { lost(w); return; }
          up = true; wait = 2000; h.postDelayed(ping, 20_000); onUp.run();
        }
      }); }
      @Override public void onClosing(WebSocket w, int code, String why) { w.close(1000, null); h.post(() -> lost(w)); }
      @Override public void onFailure(WebSocket w, Throwable t, Response r) { h.post(() -> lost(w)); }
    });
  }

  private void lost(WebSocket w) {
    if (w != ws) return;
    up = false; h.removeCallbacks(ping); w.cancel(); ws = null;
    if (!ended) { h.removeCallbacks(open); h.postDelayed(open, wait); wait = Math.min(wait * 2, 20_000); }
  }

  /** Try again now (the phone just got a network) */
  void nudge() { if (!ended && !up) { WebSocket w = ws; if (w != null) { ws = null; w.cancel(); } wait = 2000; h.removeCallbacks(open); open(); } }

  boolean publish(String topic, String text) {
    if (!up) return false;
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    str(b, topic); byte[] p = text.getBytes(StandardCharsets.UTF_8); b.write(p, 0, p.length);
    return ws.send(packet(0x30, b.toByteArray()));
  }

  void close() { ended = true; up = false; h.removeCallbacks(open); h.removeCallbacks(ping); if (ws != null) { ws.send(ByteString.of((byte) 0xe0, (byte) 0)); ws.close(1000, null); ws = null; } }

  private static void str(ByteArrayOutputStream b, String s) { byte[] u = s.getBytes(StandardCharsets.UTF_8); b.write(u.length >> 8); b.write(u.length & 255); b.write(u, 0, u.length); }
  private static ByteString packet(int type, byte[] body) {
    ByteArrayOutputStream b = new ByteArrayOutputStream(); b.write(type);
    int n = body.length;
    do { int d = n % 128; n /= 128; b.write(n > 0 ? d | 128 : d); } while (n > 0);
    b.write(body, 0, body.length);
    return ByteString.of(b.toByteArray());
  }
}
