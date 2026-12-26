package com.houseofchirag.drop;

import android.content.ClipData;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Environment;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;
import android.webkit.WebResourceResponse;
import androidx.core.content.FileProvider;
import org.json.JSONException;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Files leaving Drop (into Downloads, or to another app) and coming in from the Share menu */
final class Files {
  private static final class Out { OutputStream to; Uri uri; File file; String type; }
  private final Context c; private final ContentResolver cr; private final File box;
  private final Map<Integer, Out> open = new HashMap<>(); private final Map<String, Out> ready = new HashMap<>(); private int next = 1;

  Files(Context c) { this.c = c; cr = c.getContentResolver(); box = new File(c.getCacheDir(), "share"); Site.wipe(box); }

  synchronized int open(String name, String type, boolean share) throws IOException {
    name = name.replaceAll("[\\\\/:*?\"<>|\\p{Cntrl}]", "_").trim(); if (name.isEmpty() || name.startsWith(".")) name = "file" + name;
    if (name.length() > 180) name = name.substring(name.length() - 180);
    if (!type.matches("[\\w.+-]+/[\\w.+-]+")) { String t = MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substring(name.lastIndexOf('.') + 1).toLowerCase()); type = t == null ? "application/octet-stream" : t; }
    Out o = new Out(); o.type = type; int h = next++;
    if (share) {
      File d = new File(box, String.valueOf(h)); if (!d.mkdirs()) throw new IOException("No room to prepare that file.");
      o.file = new File(d, name); o.to = new FileOutputStream(o.file); o.uri = FileProvider.getUriForFile(c, c.getPackageName() + ".files", o.file);
    } else { // Downloads: Gallery and Google Photos show it too. It appears once complete.
      ContentValues v = new ContentValues(); v.put(MediaStore.Downloads.DISPLAY_NAME, name); v.put(MediaStore.Downloads.MIME_TYPE, type);
      v.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS); v.put(MediaStore.Downloads.IS_PENDING, 1);
      o.uri = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v); if (o.uri == null) throw new IOException("Android didn't allow saving to Downloads.");
      o.to = cr.openOutputStream(o.uri); if (o.to == null) throw new IOException("Couldn't write to Downloads.");
    }
    open.put(h, o); return h;
  }
  synchronized void write(int h, byte[] b, int from) throws IOException { Out o = open.get(h); if (o == null) throw new IOException("That file isn't open."); o.to.write(b, from, b.length - from); }
  synchronized String finish(int h) throws IOException {
    Out o = open.remove(h); if (o == null) throw new IOException("That file isn't open.");
    o.to.close();
    if (o.file == null) { ContentValues v = new ContentValues(); v.put(MediaStore.Downloads.IS_PENDING, 0); cr.update(o.uri, v, null, null); return ""; }
    ready.put(String.valueOf(h), o); return String.valueOf(h);
  }
  synchronized void abort(int h) { Out o = open.remove(h); if (o == null) return; try { o.to.close(); } catch (IOException e) { /* gone anyway */ } if (o.file != null) o.file.delete(); else cr.delete(o.uri, null, null); }
  synchronized void close() { for (Integer h : new ArrayList<>(open.keySet())) abort(h); }

  synchronized Intent intent(List<String> tokens, String text, String title) {
    ArrayList<Uri> u = new ArrayList<>(); String type = null;
    for (String t : tokens) { Out o = ready.get(t); if (o == null) continue; u.add(o.uri); String g = o.type.substring(0, o.type.indexOf('/')); type = type == null ? o.type : type.equals(o.type) ? type : type.startsWith(g + "/") ? g + "/*" : "*/*"; }
    Intent i = new Intent(u.size() > 1 ? Intent.ACTION_SEND_MULTIPLE : Intent.ACTION_SEND).setType(type == null ? "text/plain" : type).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
    if (u.size() > 1) i.putParcelableArrayListExtra(Intent.EXTRA_STREAM, u); else if (u.size() == 1) i.putExtra(Intent.EXTRA_STREAM, u.get(0));
    if (!u.isEmpty()) { ClipData d = ClipData.newRawUri("", u.get(0)); for (int n = 1; n < u.size(); n++) d.addItem(new ClipData.Item(u.get(n))); i.setClipData(d); }
    if (!text.isEmpty()) i.putExtra(Intent.EXTRA_TEXT, text); if (!title.isEmpty()) i.putExtra(Intent.EXTRA_SUBJECT, title);
    return i;
  }

  // ---- coming in
  JSONObject about(Uri u) throws JSONException {
    String name = null; try (Cursor q = cr.query(u, new String[] { OpenableColumns.DISPLAY_NAME }, null, null, null)) { if (q != null && q.moveToFirst()) name = q.getString(0); } catch (RuntimeException e) { /* some apps don't say */ }
    String t = null; try { t = cr.getType(u); } catch (RuntimeException e) { /* or this */ }
    if (name == null) { String x = t == null ? null : MimeTypeMap.getSingleton().getExtensionFromMimeType(t); name = "Shared file" + (x == null ? "" : "." + x); }
    return new JSONObject().put("name", name).put("type", t == null ? "" : t);
  }
  WebResourceResponse read(List<Uri> l, String n) {
    try { Map<String, String> h = new HashMap<>(); h.put("Cache-Control", "no-store"); return new WebResourceResponse("application/octet-stream", null, 200, "OK", h, cr.openInputStream(l.get(Integer.parseInt(n)))); }
    catch (Exception e) { return new WebResourceResponse("text/plain", "utf-8", 404, "Not found", new HashMap<>(), new java.io.ByteArrayInputStream(new byte[0])); }
  }
}
