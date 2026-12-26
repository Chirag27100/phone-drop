package com.houseofchirag.drop;

import android.content.Context;
import android.content.SharedPreferences;
import android.webkit.WebResourceResponse;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/** Drop's own files. They come with the app, so it opens at once and offline; when the site has a newer
 *  version it is fetched in the background and used from the next start. A version that doesn't start is
 *  thrown away, and the one inside the app is used again. */
final class Site {
  private static final Pattern VER = Pattern.compile("CACHE = 'phone-drop-v(\\d+)'"), SHELL = Pattern.compile("SHELL = \\[(.*?)\\]", Pattern.DOTALL), PATH = Pattern.compile("'(/[A-Za-z0-9_./-]*)'");
  private final Context c; private final SharedPreferences prefs;
  private File dir; // a newer version than the app's own, or null
  final int version;

  Site(Context c) {
    this.c = c; prefs = Share.prefs(c);
    int own = 0; try { own = version(new String(all(c.getAssets().open("web/sw.js")), StandardCharsets.UTF_8)); } catch (IOException e) { /* can't happen */ }
    int got = prefs.getInt("site", 0); File d = new File(c.getFilesDir(), "site-" + got);
    int tries = prefs.getInt("tries", 0);
    if (got > 0 && tries >= 2) { prefs.edit().putInt("bad", got).commit(); got = 0; } // started twice and never came up: not that one again
    if (got > own && d.isDirectory()) { dir = d; version = got; prefs.edit().putInt("tries", tries + 1).commit(); }
    else { version = own; prefs.edit().putInt("site", 0).putInt("tries", 0).apply(); }
    File[] old = c.getFilesDir().listFiles((x, n) -> n.startsWith("site-"));
    if (old != null) for (File f : old) if (!f.equals(dir)) wipe(f);
  }

  void works() { prefs.edit().putInt("tries", 0).apply(); }

  /** About the newest Android app: always asked from the site itself */
  static boolean online(String path) { return "/android.json".equals(path) || "/app".equals(path) || "/app.html".equals(path); }

  /** One of Drop's own files, or null: then the network is asked (/api/..., the map) */
  WebResourceResponse get(String path) {
    if (path.equals("/")) path = "/index.html";
    if (path.contains("..") || path.startsWith("/api/") || online(path)) return null;
    try {
      InputStream in = dir != null ? new FileInputStream(new File(dir, path)) : c.getAssets().open("web" + path);
      Map<String, String> h = new HashMap<>();
      h.put("Content-Security-Policy", new String(all(dir != null ? new FileInputStream(new File(dir, "csp.txt")) : c.getAssets().open("web/csp.txt")), StandardCharsets.UTF_8));
      h.put("Referrer-Policy", "no-referrer"); h.put("X-Content-Type-Options", "nosniff"); h.put("Cache-Control", "no-store");
      String t = type(path);
      return new WebResourceResponse(t, t.startsWith("image/") ? null : "utf-8", 200, "OK", h, in);
    } catch (IOException e) { return null; }
  }

  static String type(String p) {
    String e = p.substring(p.lastIndexOf('.') + 1);
    switch (e) {
      case "html": return "text/html"; case "js": return "application/javascript"; case "css": return "text/css";
      case "png": return "image/png"; case "webmanifest": return "application/manifest+json"; default: return "application/octet-stream";
    }
  }

  /** Off the main thread: is there a newer Drop? All of it is fetched before any of it is used. */
  void update() {
    OkHttpClient http = new OkHttpClient.Builder().callTimeout(60, TimeUnit.SECONDS).build();
    File tmp = new File(c.getFilesDir(), "new-site");
    try {
      wipe(tmp);
      String sw = new String(fetch(http, "/sw.js", null), StandardCharsets.UTF_8); int v = version(sw);
      if (v <= version || v <= prefs.getInt("site", 0) || v == prefs.getInt("bad", 0)) return;
      Matcher m = SHELL.matcher(sw); if (!m.find()) return;
      Set<String> paths = new LinkedHashSet<>(); paths.add("/sw.js"); Matcher p = PATH.matcher(m.group(1)); while (p.find()) paths.add(p.group(1));
      paths.add("/icons/favicon-32.png");
      if (!paths.contains("/") || !paths.contains("/drop.js")) return;
      String[] csp = new String[1];
      for (String path : paths) {
        if (path.contains("..")) return;
        byte[] b = fetch(http, path, path.equals("/") ? csp : null); if (b.length == 0) return;
        if (path.equals("/")) b = new String(b, StandardCharsets.UTF_8).replaceAll("<script[^>]*src=\"/\\.netlify/[^>]*></script>", "").getBytes(StandardCharsets.UTF_8); // the host's own badge: only Drop's code runs in the app
        write(new File(tmp, path.equals("/") ? "/index.html" : path), b);
      }
      if (csp[0] == null || !csp[0].contains("script-src 'self'")) return; // never run Drop without its security rules
      write(new File(tmp, "csp.txt"), csp[0].getBytes(StandardCharsets.UTF_8));
      if (version(new String(fetch(http, "/sw.js", null), StandardCharsets.UTF_8)) != v) return; // changed halfway: next time
      File to = new File(c.getFilesDir(), "site-" + v); wipe(to);
      if (tmp.renameTo(to)) prefs.edit().putInt("site", v).putInt("tries", 0).commit();
    } catch (IOException e) { /* offline: next time */ } finally { wipe(tmp); }
  }

  private static byte[] fetch(OkHttpClient http, String path, String[] csp) throws IOException {
    try (Response r = http.newCall(new Request.Builder().url(BuildConfig.SITE + path).header("Cache-Control", "no-cache").build()).execute()) {
      if (r.code() != 200 || r.body() == null) throw new IOException(path + " " + r.code());
      if (csp != null) csp[0] = r.header("Content-Security-Policy");
      return r.body().bytes();
    }
  }
  private static int version(String sw) { Matcher m = VER.matcher(sw); return m.find() ? Integer.parseInt(m.group(1)) : 0; }
  private static void write(File f, byte[] b) throws IOException { File d = f.getParentFile(); if (d != null) d.mkdirs(); try (FileOutputStream o = new FileOutputStream(f)) { o.write(b); } }
  static byte[] all(InputStream in) throws IOException { try (in) { ByteArrayOutputStream o = new ByteArrayOutputStream(); byte[] b = new byte[16384]; for (int n; (n = in.read(b)) > 0; ) o.write(b, 0, n); return o.toByteArray(); } }
  static void wipe(File f) { File[] l = f.listFiles(); if (l != null) for (File x : l) wipe(x); f.delete(); }
}
