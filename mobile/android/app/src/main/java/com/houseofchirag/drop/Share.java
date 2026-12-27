package com.houseofchirag.drop;

import android.content.Context;
import android.content.SharedPreferences;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** One friend we're sharing with, until a set time or (ever) until it's stopped. `key` can only be used to tell them where we are. */
final class Share {
  static final long MAX = 8 * 3600_000L, EVER = 4102444800000L; // EVER: the end time of a share that goes on until stopped (the year 2100)
  final String sid, me, to, name; final byte[] key; final long until;
  // the last position they were sent
  double lat, lon; float acc; long sentAt, noteAt; boolean sent;

  boolean ever() { return until >= EVER; }
  /** What the friend is told: with "until stopped", each message renews it for 8 hours (see LOC in web/drop.js) */
  long tell() { return ever() ? System.currentTimeMillis() + MAX : until; }

  Share(String sid, String me, String to, String name, byte[] key, long until) {
    this.sid = sid; this.me = me; this.to = to; this.name = name; this.key = key; this.until = until;
  }

  /** From the page's link (or our own store): checked, or null */
  static Share read(JSONObject o, String me) {
    String sid = o.optString("sid"), to = o.optString("to"), name = o.optString("name").replaceAll("\\p{C}", "").trim();
    long until = o.optLong("until"), now = System.currentTimeMillis();
    byte[] key;
    try { key = Base64.getUrlDecoder().decode(o.optString("key")); } catch (IllegalArgumentException e) { return null; }
    if (!sid.matches("[A-Za-z0-9_-]{6,24}") || !to.matches("[A-Za-z0-9_-]{16}") || !me.matches("[A-Za-z0-9_-]{16}") || key.length != 32) return null;
    if (o.optBoolean("ever")) until = EVER;
    else if (until <= now || until > now + MAX + 60_000) return null;
    if (name.isEmpty()) name = "a friend";
    return new Share(sid, me, to, name.length() > 40 ? name.substring(0, 40) : name, key, until);
  }

  JSONObject json() throws JSONException {
    return new JSONObject().put("sid", sid).put("me", me).put("to", to).put("name", name).put("until", until).put("ever", ever())
      .put("key", Base64.getUrlEncoder().withoutPadding().encodeToString(key));
  }

  // ---- kept in the app's private storage, so sharing survives Android restarting the service
  static SharedPreferences prefs(Context c) { return c.getSharedPreferences("drop", Context.MODE_PRIVATE); }

  static List<Share> load(Context c) {
    List<Share> out = new ArrayList<>();
    try {
      JSONArray a = new JSONArray(prefs(c).getString("shares", "[]"));
      for (int i = 0; i < a.length(); i++) { Share s = read(a.getJSONObject(i), a.getJSONObject(i).optString("me")); if (s != null) out.add(s); }
    } catch (JSONException e) { /* start fresh */ }
    return out;
  }

  static void save(Context c, Iterable<Share> all) {
    JSONArray a = new JSONArray();
    try { for (Share s : all) a.put(s.json()); } catch (JSONException e) { return; }
    prefs(c).edit().putString("shares", a.toString()).apply();
  }

  /** Proves a link came from our own page: made here, given only to our site, never sent over the network */
  static String secret(Context c) {
    String s = prefs(c).getString("secret", null);
    if (s == null) {
      byte[] b = new byte[24]; new SecureRandom().nextBytes(b);
      s = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
      prefs(c).edit().putString("secret", s).apply();
    }
    return s;
  }
}
