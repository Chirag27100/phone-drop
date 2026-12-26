#!/bin/bash
# The signed app on an emulated phone: does it install, open Drop from inside itself, and reach the live site?
adb install Drop.apk || exit 1
adb shell settings put global hide_error_dialogs 1
sleep 25
adb logcat -c
adb shell am start -W -n com.houseofchirag.drop/.MainActivity
sleep 30
adb exec-out screencap -p > shot-release.png
adb shell dumpsys activity activities | grep -m3 -i "ResumedActivity"
adb logcat -d -b crash | tail -20
adb shell uiautomator dump /sdcard/u.xml > /dev/null; adb shell cat /sdcard/u.xml > u.xml
grep -q 'Send photos and files' u.xml && grep -q 'package="com.houseofchirag.drop"' u.xml && echo "Drop is on screen, in the app" || exit 1
adb shell pm get-app-links com.houseofchirag.drop
