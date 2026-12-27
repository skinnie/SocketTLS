#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
: "${API:?Set API to the absolute path of net_rim_api.jar}"
out=${1:-build}
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/classes"
"${JDK:+$JDK/}javac" -nowarn -source 1.3 -target 1.3 -bootclasspath "$API" \
    -encoding UTF-8 -sourcepath src -d "$tmp/classes" src/SocketTLS/*.java src/boldhttps/*.java
python3 roots.py "$tmp/classes" > "$tmp/roots.sha256"
mkdir -p "$tmp/classes/META-INF"
cp LICENSE CREDITS.md licenses/*.txt "$tmp/roots.sha256" "$tmp/classes/META-INF/"
"${JDK:+$JDK/}jar" cf "$tmp/sockettls.jar" -C "$tmp/classes" .
mv "$tmp/sockettls.jar" "$out/sockettls.jar"
cp setup_https.html setup_https.py README.md LICENSE CREDITS.md "$tmp/"
cp -r licenses "$tmp/"
cp "$out/sockettls.jar" "$tmp/"
(cd "$tmp" && python3 -m zipfile -c sockettls.zip sockettls.jar setup_https.html setup_https.py README.md LICENSE CREDITS.md licenses roots.sha256)
mv "$tmp/sockettls.zip" "$out/sockettls.zip"
echo "Built $out/sockettls.jar and $out/sockettls.zip"
