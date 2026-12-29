#!/bin/bash
# Downloads what the tests need into tests/.autopsy (about 1.3 GB download,
# 0.6 GB kept): the real Autopsy libraries and a Linux build of the Sleuth Kit
# library, because the Autopsy zip only contains the Windows one.
# Needs Linux (x86_64), Java 17 or newer, curl, unzip and dpkg-deb.
# On Debian/Ubuntu also: apt-get install libbfio1 libewf2 libvhdi1 libvmdk1 libafflib0t64
set -euo pipefail
cd "$(dirname "$0")"
VERSION=4.23.1
TSK=4.14.0   # newest release with a Linux package; works with the 4.15.0 classes
BASE=https://github.com/sleuthkit
[ -f .autopsy/ready ] && exit 0
rm -rf .autopsy
mkdir -p .autopsy
cd .autopsy
if [ -n "${AUTOPSY_ZIP:-}" ]; then ZIP=$AUTOPSY_ZIP; else
    ZIP=autopsy.zip
    curl -fSL -o "$ZIP" "$BASE/autopsy/releases/download/autopsy-$VERSION/autopsy-$VERSION.zip"
fi
unzip -q "$ZIP" "autopsy-$VERSION/autopsy/modules/*.jar" "autopsy-$VERSION/platform/*.jar"
mv "autopsy-$VERSION" app
rm -f autopsy.zip
curl -fsSL -o tsk.deb "$BASE/sleuthkit/releases/download/sleuthkit-$TSK/sleuthkit-java_$TSK-1_amd64.deb"
dpkg-deb -x tsk.deb tsk
rm tsk.deb
mkdir -p overlay/NATIVELIBS/amd64/linux
cp tsk/usr/lib/x86_64-linux-gnu/libtsk_jni.so.0.0.0 overlay/NATIVELIBS/amd64/linux/libtsk_jni.so
touch ready
