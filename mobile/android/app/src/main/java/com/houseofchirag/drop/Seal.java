package com.houseofchirag.drop;

import org.json.JSONException;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** The same sealed envelope web/drop.js makes (AES-GCM), marked s: 'loc' for the location-only key */
final class Seal {
  private static final SecureRandom RND = new SecureRandom();

  static JSONObject seal(Share s, JSONObject msg) throws GeneralSecurityException, JSONException {
    byte[] mid = new byte[9], iv = new byte[12];
    RND.nextBytes(mid); RND.nextBytes(iv);
    msg.put("ts", System.currentTimeMillis()).put("mid", b64(mid));
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(s.key, "AES"), new GCMParameterSpec(128, iv));
    c.updateAAD((s.me + ">" + s.to).getBytes(StandardCharsets.UTF_8));
    return new JSONObject().put("v", 1).put("s", "loc").put("f", s.me).put("n", b64(iv))
      .put("c", b64(c.doFinal(msg.toString().getBytes(StandardCharsets.UTF_8))));
  }

  private static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
}
