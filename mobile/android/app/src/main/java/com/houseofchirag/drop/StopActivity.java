package com.houseofchirag.drop;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/** "Stop sharing" on the notification: stops at once, then opens Drop so it shows that too */
public final class StopActivity extends Activity {
  @Override protected void onCreate(Bundle b) {
    super.onCreate(b);
    StringBuilder off = new StringBuilder();
    for (Share s : Share.load(this)) off.append(off.length() > 0 ? "," : "").append(s.sid);
    ShareService.stop(this, null);
    startActivity(new Intent(this, MainActivity.class).putExtra("off", off.toString()).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP));
    finish();
  }
}
