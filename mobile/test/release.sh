#!/bin/bash
# The signed app on an emulated phone: does it install, open Drop from inside itself, and reach the live site?
adb install Drop.apk || exit 1
adb shell settings put global hide_error_dialogs 1
# A phone that has just started restarts Google Play services, and Android then closes every app using it: wait for that to pass
sleep 60; for i in $(seq 40); do l=$(adb shell cat /proc/loadavg | cut -d. -f1); [ "$l" -lt 4 ] && c=$((c+1)) || c=0; [ "${c:-0}" -ge 3 ] && break; sleep 4; done
adb logcat -c
adb shell am start -W -n com.houseofchirag.drop/.MainActivity
sleep 30
adb exec-out screencap -p > shot-release.png
adb shell dumpsys activity activities | grep -m3 -i "ResumedActivity"
adb logcat -d -b crash | tail -20
adb logcat -d -b events | grep am_kill | grep houseofchirag
adb shell uiautomator dump /sdcard/u.xml > /dev/null; adb shell cat /sdcard/u.xml > u.xml
grep -q 'Send photos and files' u.xml && grep -q 'package="com.houseofchirag.drop"' u.xml && echo "Drop is on screen, in the app" || exit 1
adb shell pm get-app-links com.houseofchirag.drop
