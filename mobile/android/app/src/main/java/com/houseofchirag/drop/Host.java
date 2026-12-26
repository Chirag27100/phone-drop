package com.houseofchirag.drop;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.MutableContextWrapper;
import android.graphics.Color;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.view.ViewGroup;
import android.webkit.GeolocationPermissions;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.PermissionRequest;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.EditText;
import android.widget.Toast;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebSettingsCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** The page. It belongs to the app rather than to the screen, so a transfer carries on when Drop is
 *  swiped away; with nothing to do it is closed together with the screen. Main thread only. */
final class Host {
  private static Host one;
  static Host get() { return one; }
  static Host open(Context c) { if (one == null) one = new Host(c.getApplicationContext()); return one; }

  private static final Uri SITE = Uri.parse(BuildConfig.SITE);
  private static final ExecutorService io = Executors.newSingleThreadExecutor();
  private final Context app; private final MutableContextWrapper ctx; private final Handler h = new Handler(Looper.getMainLooper());
  final WebView web; private final Site site; private final Files files;
  MainActivity screen; // null while Drop is off screen for good
  private JavaScriptReplyProxy page; private boolean up; int busy; String busyText = "";
  private final List<String> hashes = new ArrayList<>(); // links to open once the page is ready
  private List<Uri> shared = new ArrayList<>(); private String sharedText; private boolean sharedNew;
  private Integer theme;

  @SuppressLint("SetJavaScriptEnabled")
  private Host(Context c) {
    app = c; ctx = new MutableContextWrapper(c); site = new Site(c); files = new Files(c);
    WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG);
    web = new WebView(ctx);
    web.setBackgroundColor(Color.TRANSPARENT);
    web.setRendererPriorityPolicy(WebView.RENDERER_PRIORITY_IMPORTANT, false); // off screen too: files may still be moving
    WebSettings s = web.getSettings();
    s.setJavaScriptEnabled(true); s.setDomStorageEnabled(true); s.setMediaPlaybackRequiresUserGesture(false);
    s.setAllowFileAccess(false); s.setAllowContentAccess(false); s.setGeolocationEnabled(true); s.setSupportMultipleWindows(false); s.setTextZoom(100);
    s.setUserAgentString(s.getUserAgentString().replace("; wv", "").replaceAll("Version/\\S+ ", "") + " DropApp/2");
    if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_AUTHENTICATION)) WebSettingsCompat.setWebAuthenticationSupport(s, WebSettingsCompat.WEB_AUTHENTICATION_SUPPORT_FOR_APP); // the same passkey as in Chrome
    web.setWebViewClient(new Client()); web.setWebChromeClient(new Chrome());
    Set<String> origin = Collections.singleton(BuildConfig.SITE); // nothing else can ever talk to the app
    WebViewCompat.addWebMessageListener(web, "DropNative", origin, (v, m, from, main, reply) -> { if (main) { page = reply; take(m); } });
    try {
      String js = new String(Site.all(c.getAssets().open("app.js")), StandardCharsets.UTF_8);
      JSONObject init = new JSONObject().put("app", BuildConfig.APP).put("notif", Push.state(c, null)).put("bin", WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_ARRAY_BUFFER));
      WebViewCompat.addDocumentStartJavaScript(web, "const INIT = " + init + ";\n" + js, origin);
    } catch (IOException | JSONException e) { throw new IllegalStateException(e); }
    web.loadUrl(BuildConfig.SITE + "/#app=android." + Share.secret(c)); // (the location service: see LinkActivity)
    new Thread(site::update, "site").start();
  }

  // ---- on and off the screen
  void show(MainActivity a) {
    screen = a; ctx.setBaseContext(a); if (web.getParent() != null) ((ViewGroup) web.getParent()).removeView(web);
    if (theme != null) a.theme(theme);
    say("notif", "notif", Push.state(app, a));
  }
  void refresh(MainActivity a) { say("notif", "notif", Push.state(app, a)); } // back on screen: maybe changed in Settings
  void hide(MainActivity a) {
    if (screen != a) return;
    screen = null; ctx.setBaseContext(app); if (web.getParent() != null) ((ViewGroup) web.getParent()).removeView(web);
    if (busy == 0) close();
  }
  private void close() { if (one == this) one = null; if (web.getParent() != null) ((ViewGroup) web.getParent()).removeView(web); web.destroy(); files.close(); WorkService.stop(app); }

  void hash(String s) { if (up) say("hash", "hash", s); else hashes.add(s); }
  void share(List<Uri> u, String text) { shared = u; sharedText = text; sharedNew = true; if (up) { sharedNew = false; say("shared", "x", ""); } }
  void push() { say("push", "x", ""); }

  private void say(String ev, String k, String v) { if (page != null) try { page.postMessage(new JSONObject().put("ev", ev).put(k, v).toString()); } catch (JSONException e) { /* no */ } }
  private void ok(int id, JSONObject o) { try { page.postMessage((o == null ? new JSONObject() : o).put("id", id).toString()); } catch (JSONException e) { /* no */ } }
  private void no(int id, String err) { try { page.postMessage(new JSONObject().put("id", id).put("err", err == null ? "It didn't work." : err).toString()); } catch (JSONException e) { /* no */ } }
  private interface Work { JSONObject run() throws Exception; }
  private void later(int id, Work w) { io.execute(() -> { try { JSONObject o = w.run(); h.post(() -> ok(id, o)); } catch (Exception e) { h.post(() -> no(id, e.getMessage())); } }); }

  // ---- what the page asks for (assets/app.js)
  private void take(WebMessageCompat m) {
    if (m.getType() == WebMessageCompat.TYPE_ARRAY_BUFFER) {
      byte[] raw = m.getArrayBuffer(); if (raw.length < 8) return;
      ByteBuffer b = ByteBuffer.wrap(raw); int f = b.getInt(), id = b.getInt();
      later(id, () -> { files.write(f, raw, 8); return null; }); return;
    }
    try {
      JSONObject o = new JSONObject(m.getData()); int id = o.getInt("id"); String op = o.getString("op");
      switch (op) {
        case "open": later(id, () -> new JSONObject().put("h", files.open(o.optString("name"), o.optString("type"), "share".equals(o.optString("dest"))))); break;
        case "b64": later(id, () -> { files.write(o.getInt("h"), Base64.getDecoder().decode(o.getString("d")), 0); return null; }); break;
        case "close": later(id, () -> new JSONObject().put("token", files.finish(o.getInt("h")))); break;
        case "abort": later(id, () -> { files.abort(o.getInt("h")); return null; }); break;
        case "share": {
          List<String> t = new ArrayList<>(); JSONArray a = o.getJSONArray("files"); for (int i = 0; i < a.length(); i++) t.add(a.getString(i));
          if (screen == null) { no(id, "Open Drop first."); break; }
          screen.startActivity(Intent.createChooser(files.intent(t, o.optString("text"), o.optString("title")), null)
            .putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, new ComponentName[] { new ComponentName(app, MainActivity.class) })); ok(id, null); break;
        }
        case "copy": app.getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("Drop", o.optString("text"))); ok(id, null); break;
        case "paste": { // only while Drop is in front (Android sees to that), after a tap on Paste
          ClipData d = app.getSystemService(ClipboardManager.class).getPrimaryClip(); CharSequence t = d == null || d.getItemCount() == 0 ? null : d.getItemAt(0).coerceToText(app);
          ok(id, new JSONObject().put("text", t == null ? "" : t.toString())); break;
        }
        case "toast": Toast.makeText(app, o.optString("text"), Toast.LENGTH_LONG).show(); ok(id, null); break;
        case "awake": if (screen != null) screen.awake(o.optBoolean("on")); ok(id, null); break;
        case "busy": busy = o.optInt("n"); busyText = o.optString("text"); ok(id, null); work(); break;
        case "names": Share.prefs(app).edit().putString("names", o.getJSONObject("names").toString()).apply(); ok(id, null); break;
        case "theme": theme = Color.parseColor(o.getString("color")); if (screen != null) screen.theme(theme); ok(id, null); break;
        case "notifAsk": if (screen == null) ok(id, new JSONObject().put("notif", Push.state(app, null)));
          else screen.ask(new String[] { Push.PERMISSION }, () -> { try { ok(id, new JSONObject().put("notif", Push.state(app, screen))); } catch (JSONException e) { /* no */ } }); break;
        case "notify": Push.show(app, o.optString("title"), o.optString("body"), o.optString("tag")); ok(id, null); break;
        case "pushGet": ok(id, Push.saved(app)); break;
        case "pushOn": Push.on(app, o.getString("key"), (sub, err) -> h.post(() -> { if (sub != null) ok(id, sub); else no(id, err); })); break;
        case "pushOff": Push.off(app); ok(id, null); break;
        case "shared": {
          JSONArray a = new JSONArray(); for (int i = 0; i < shared.size(); i++) a.put(files.about(shared.get(i)).put("i", i));
          ok(id, new JSONObject().put("files", a).put("text", sharedText == null ? "" : sharedText)); break;
        }
        case "loaded": site.works(); ok(id, null); break;
        case "up": up = true; ok(id, null); for (String x : hashes) hash(x); hashes.clear(); if (sharedNew) { sharedNew = false; say("shared", "x", ""); } break;
        default: no(id, "Unknown: " + op);
      }
    } catch (JSONException | IllegalArgumentException | ActivityNotFoundException e) { /* not something our page sends */ }
  }

  private final Runnable rest = this::rest;
  private void rest() { if (one != this || busy > 0) return; WorkService.stop(app); if (screen == null) close(); }
  private void work() {
    h.removeCallbacks(rest);
    if (busy > 0) WorkService.show(app, busyText);
    else h.postDelayed(rest, 6000); // not at once: "received" still has to reach the other phone, and without the service Android may freeze us right away
  }

  // ---- loading: Drop's own files from the app, the rest from the network
  private static boolean ours(Uri u) { return SITE.getScheme().equals(u.getScheme()) && SITE.getAuthority().equals(u.getAuthority()); }

  private final class Client extends WebViewClient {
    @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
      Uri u = r.getUrl(); if (!ours(u) || !"GET".equals(r.getMethod())) return null;
      String p = u.getPath() == null ? "/" : u.getPath();
      if (p.startsWith("/__app/shared/")) return files.read(shared, p.substring(14));
      return site.get(p);
    }
    @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
      Uri u = r.getUrl(); if (!r.isForMainFrame()) return !ours(u);
      if (ours(u) && !Site.online(u.getPath())) return false; // (the page to get a new app opens in the browser, which can download it)
      if ("intent".equals(u.getScheme())) { // "share my location with Drop closed"
        try { Uri d = Intent.parseUri(u.toString(), Intent.URI_INTENT_SCHEME).getData(); if (screen != null && d != null && "houseofchirag-drop".equals(d.getScheme())) screen.startActivity(new Intent(Intent.ACTION_VIEW, d, screen, LinkActivity.class)); } catch (URISyntaxException e) { /* no */ }
        return true;
      }
      if (screen != null && ("https".equals(u.getScheme()) || "http".equals(u.getScheme()) || "geo".equals(u.getScheme()) || "mailto".equals(u.getScheme())))
        try { screen.startActivity(new Intent(Intent.ACTION_VIEW, u)); } catch (ActivityNotFoundException e) { Toast.makeText(app, "No app can open that.", Toast.LENGTH_SHORT).show(); }
      return true;
    }
    @Override public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail d) { // the page crashed or Android needed the memory
      MainActivity a = screen; busy = 0; close(); if (a != null) a.recreate(); return true;
    }
  }

  private final class Chrome extends WebChromeClient {
    @Override public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams p) {
      if (screen == null) return false;
      screen.pick(cb, p); return true;
    }
    @Override public void onPermissionRequest(PermissionRequest r) {
      if (screen == null || !ours(Uri.parse(r.getOrigin().toString()))) { r.deny(); return; }
      List<String> need = new ArrayList<>(), grant = new ArrayList<>();
      for (String x : r.getResources()) {
        if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(x)) { need.add(Manifest.permission.CAMERA); grant.add(x); }
        if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(x)) { need.add(Manifest.permission.RECORD_AUDIO); grant.add(x); }
      }
      if (grant.isEmpty()) { r.deny(); return; }
      screen.ask(need.toArray(new String[0]), () -> { for (String n : need) if (!MainActivity.has(app, n)) { r.deny(); return; } r.grant(grant.toArray(new String[0])); });
    }
    @Override public void onGeolocationPermissionsShowPrompt(String o, GeolocationPermissions.Callback cb) {
      if (screen == null || !ours(Uri.parse(o))) { cb.invoke(o, false, false); return; }
      screen.ask(new String[] { Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION }, () -> cb.invoke(o, MainActivity.has(app, Manifest.permission.ACCESS_COARSE_LOCATION), false));
    }
    @Override public boolean onJsAlert(WebView v, String u, String m, JsResult r) { if (screen == null) { r.cancel(); return true; } box(m).setPositiveButton("OK", (d, w) -> r.confirm()).setOnCancelListener(d -> r.cancel()).show(); return true; }
    @Override public boolean onJsConfirm(WebView v, String u, String m, JsResult r) { if (screen == null) { r.cancel(); return true; } box(m).setPositiveButton("OK", (d, w) -> r.confirm()).setNegativeButton("Cancel", (d, w) -> r.cancel()).setOnCancelListener(d -> r.cancel()).show(); return true; }
    @Override public boolean onJsPrompt(WebView v, String u, String m, String def, JsPromptResult r) {
      if (screen == null) { r.cancel(); return true; }
      EditText t = new EditText(screen); t.setText(def); t.setSingleLine();
      box(m).setView(t).setPositiveButton("OK", (d, w) -> r.confirm(t.getText().toString())).setNegativeButton("Cancel", (d, w) -> r.cancel()).setOnCancelListener(d -> r.cancel()).show(); return true;
    }
    private AlertDialog.Builder box(String m) { return new AlertDialog.Builder(screen).setMessage(m); }
  }
}
