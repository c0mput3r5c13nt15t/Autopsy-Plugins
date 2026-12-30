#!/bin/bash
# Runs all tests, or only those named, e.g.: tests/run.sh test_thumbnails
set -euo pipefail
cd "$(dirname "$0")"
./setup.sh
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/user/var/log" "$WORK/user/python_modules"
JARS=$(find "$PWD/.autopsy/app" -name '*.jar' | sort | tr '\n' ':')
# Autopsy's reports need its own version of this library, not an older one found first.
JARS="$(find "$PWD/.autopsy/app/autopsy/modules/ext" -name 'commons-lang3-*.jar' | sort -V | tail -1):$JARS"
export LD_LIBRARY_PATH="$PWD/.autopsy/tsk/usr/lib/x86_64-linux-gnu"
java -Djava.awt.headless=true -Dnetbeans.user="$WORK/user" -Djava.io.tmpdir="$WORK" \
    -Djavax.xml.transform.TransformerFactory=com.sun.org.apache.xalan.internal.xsltc.trax.TransformerFactoryImpl \
    -Dpython.dont_write_bytecode=true -Dpython.cachedir.skip=true \
    -cp "$PWD/.autopsy/overlay:$JARS" org.python.util.jython run_tests.py "$@"
