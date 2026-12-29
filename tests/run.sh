#!/bin/bash
# Runs all tests, or only those named, e.g.: tests/run.sh test_thumbnails
set -euo pipefail
cd "$(dirname "$0")"
./setup.sh
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/user/var/log" "$WORK/user/python_modules"
JARS=$(find "$PWD/.autopsy/app" -name '*.jar' | sort | tr '\n' ':')
export LD_LIBRARY_PATH="$PWD/.autopsy/tsk/usr/lib/x86_64-linux-gnu"
java -Djava.awt.headless=true -Dnetbeans.user="$WORK/user" -Djava.io.tmpdir="$WORK" \
    -Dpython.dont_write_bytecode=true -Dpython.cachedir.skip=true \
    -cp "$PWD/.autopsy/overlay:$JARS" org.python.util.jython run_tests.py "$@"
