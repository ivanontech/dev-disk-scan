#!/bin/sh
# Runs every Dev Disk Scan test. Each test builds a small synthetic home folder under
# $TMPDIR and deletes it afterwards. tmutil and docker are replaced by fake scripts.
set -e
cd "$(dirname "$0")"
python3 -m unittest -v tests.test_diskscan
