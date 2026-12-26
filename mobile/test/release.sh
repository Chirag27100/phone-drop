#!/bin/bash
# The signed app on an emulated phone: does it install, open Drop from inside itself, and stay open?
#   release.sh [passkeys]    passkeys: this phone is new enough for them, so "I already use Drop" must be there
adb install Drop.apk || exit 1
adb shell settings put global hide_error_dialogs 1
# A phone that has just started restarts Google Play services, and Android then closes every app using it: wait for that to pass
sleep 60; for i in $(seq 40); do l=$(adb shell cat /proc/loadavg | cut -d. -f1); [ "$l" -lt 4 ] && c=$((c+1)) || c=0; [ "${c:-0}" -ge 3 ] && break; sleep 4; done
adb logcat -c
adb shell am start -W -n com.houseofchirag.drop/.MainActivity
sleep 20
adb exec-out screencap -p > shot-release.png
adb shell dumpsys webviewupdate | grep -i "current webview"
adb shell dumpsys activity activities | grep -m1 -i "ResumedActivity"
adb logcat -d -b crash | tail -20
adb logcat -d -b events | grep am_kill | grep houseofchirag
adb shell pm get-app-links com.houseofchirag.drop | grep "drop.houseofchirag"
# (the first look only wakes up reading the page's text, so look again)
for i in 1 2 3 4 5 6; do
  adb shell uiautomator dump /sdcard/u.xml > /dev/null; adb shell cat /sdcard/u.xml > u.xml
  grep -q 'com.houseofchirag.drop' u.xml && grep -q 'Send photos and files' u.xml && seen=1 && break; sleep 4
done
grep -o 'text="[^"]\+"' u.xml | sort -u | head -20
[ "$seen" = 1 ] && echo "Drop is on screen, in the app" || exit 1
[ "$1" != passkeys ] || grep -q 'I already use Drop' u.xml && echo "ok ($1)" || { echo "no passkey button"; exit 1; }
