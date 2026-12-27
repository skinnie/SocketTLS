# Integrating SocketTLS into BlackBerry apps

- Use the integrated boldhttps package. Do not add a second BoldHTTPS, SocketTLS or Bouncy Castle tree. Keep handset code compatible with Java 1.3 and the BlackBerry API.
- Read README.md for examples. Use BoldHTTPS.get and BoldHTTPS.post for small text responses, NetConnection for streaming and SocketTLS.connect for implicit TLS. Run blocking calls off the UI thread. Always close connections in finally. Keep Wi-Fi as the default and make carrier use explicit.
- Use DNS names, validate redirects before following them, and refuse HTTP downgrades. Never disable verification, accept untrusted certificates, log credentials or substitute clock-based randomness.
- Compile the library into each app. Run ./build.sh before consuming the JAR or run roots.py on clean compiled classes for source builds. Preserve ca.count and every numbered DER at the classpath root through ProGuard and RAPC. Verify their bytes in the shipped CODs.
- Include setup_https.html, setup_https.py, CREDITS.md, LICENSE, licenses/ and the actual build's root manifest in the installer. Generate private seed files only on the user's trusted computer. Never package them. Use separate private RMS stores per app. If customizing the seed filename, update SessionRandom and both setup tools together.
- Run ./test.sh with JDK and API set. Test the final app on the target device before claiming hardware compatibility. Document what was tested and preserve upstream attribution.
