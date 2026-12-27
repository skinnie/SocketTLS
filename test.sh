#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export JDK="${JDK:-$(dirname "$(command -v javac)")}"
export JAR="$PWD/build/sockettls.jar"
./build.sh
python3 tests/check_bundle.py
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$JDK/javac" -cp "$JAR:$API" -d "$tmp" tests/CertificateRequestHashTest.java
"$JDK/java" -cp "$tmp:$JAR:$API" org.bouncycastle.crypto.tls.CertificateRequestHashTest
timeout 60 python3 tests/setup_test.py
timeout 120 python3 tests/test.py
