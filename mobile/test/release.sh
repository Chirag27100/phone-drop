#!/bin/bash
# The signed app on an emulated phone: does it install, and open the live Drop full screen?
adb install Drop.apk || exit 1
adb shell settings put global hide_error_dialogs 1
adb shell am set-debug-app --persistent com.android.chrome
adb shell "echo '_ --disable-fre --no-first-run --no-default-browser-check' > /data/local/tmp/chrome-command-line"
sleep 25
adb shell am start -W -n com.houseofchirag.drop/.MainActivity
sleep 30
adb exec-out screencap -p > shot-release.png
adb forward tcp:9333 localabstract:chrome_devtools_remote
curl -s http://127.0.0.1:9333/json | grep '"url"' | sed 's/#.*/#(hidden)/'
adb shell dumpsys activity activities | grep -m3 -i "ResumedActivity"
adb logcat -d -b crash | tail -20
curl -s http://127.0.0.1:9333/json | grep -q 'drop.houseofchirag.com' || exit 1
