# SocketTLS for BlackBerry OS 7.1

Build HTTPS and TLS 1.2 into a BlackBerry app with one library. This fork of [wumbomumbo/SocketTLS](https://github.com/wumbomumbo/SocketTLS) includes BoldHTTPS, the certificate checks used in [BoldMail](https://github.com/skinnie/BoldMail), and a selection of Mozilla roots. It runs inside your app and leaves the phone's OS and other apps unchanged.

**Using a coding assistant?** Give it this prompt.

> Build my BlackBerry Bold 9900 app using skinnie/SocketTLS. Follow its AGENTS.md. Use BoldHTTPS for HTTPS, include the one-time setup tools and credits, and check that all trust resources reach the final CODs.

## Quick start

1. Build the developer kit below. Feed `build/sockettls.jar` into your app's shrink, preverify and RAPC build so the code and resources go into your app's CODs. Use only one copy of Bouncy Castle. The JAR is an input to the build, not an installer.
2. Ship the setup tools and notices from `build/sockettls.zip` alongside your app. Keep the JAR for developers.
3. On a trusted computer, extract the tools and open [setup_https.html](setup_https.html) locally. Save a fresh 48-byte file as `BlackBerry/boldhttps.bin` on the microSD card. Alternatively, run `python3 setup_https.py /path/to/card`. Set up one app at a time.
4. Disconnect USB, check the phone clock, open the app and allow card and Internet access. The first connection imports and deletes the file. The app automatically maintains its private random state in RMS from then on.

The setup file supplies randomness for unsigned apps. It contains no certificates. Never share, back up, ship or reuse it. Generate a fresh one for a new installation or after clearing RMS. Never restore an older copy of random state.

## Using the library

Run these calls on a worker thread and handle `IOException`. The default route is Wi-Fi.

```java
import boldhttps.BoldHTTPS;
import boldhttps.SocketTLS;
import boldhttps.TLSSocket;
```

For small UTF-8 responses, use GET or POST. Substitute your service URLs.

```java
String page = BoldHTTPS.get("https://example.com/");
String result = BoldHTTPS.post("https://example.com/api", "application/json", "{\"id\":1}");
```

These helpers accept HTTPS on port 443, return 2xx responses up to 256 KiB and throw on other statuses. Escape the URL and omit fragments. Redirects are left to the app. For downloads, status codes or headers use [NetConnection](src/boldhttps/NetConnection.java).

```java
boldhttps.NetConnection.Request request = new boldhttps.NetConnection.Request();
boldhttps.NetConnection c = boldhttps.NetConnection.open(url, request);
try {
    if (c.getResponseCode() == 200) {
        java.io.InputStream in = c.openInputStream();
        byte[] buffer = new byte[4096];
        int n;
        while ((n = in.read(buffer)) != -1) fileOutput.write(buffer, 0, n);
    }
} finally {
    c.close();
}
```

Here `fileOutput` is your destination stream. Use `new NetConnection.Request(true)` to select mobile data. Call `request.cancel()` from another thread to request shutdown. An OS connect may still block.

For a service that starts TLS immediately, such as IMAP on port 993, use the encrypted streams directly.

```java
TLSSocket socket = SocketTLS.connect("imap.gmail.com", 993);
try {
    java.io.InputStream in = socket.getInputStream();
    java.io.OutputStream out = socket.getOutputStream();
    int firstGreetingByte = in.read();
    // Your app handles the mail protocol.
} finally {
    socket.close();
}
```

Use `SocketTLS.connect(host, port, true)` for mobile data. For SMTP STARTTLS, wait for a successful upgrade reply, then call `boldhttps.Client.handshake(host, in, out)` on the existing streams. Use only the returned protocol's encrypted streams afterward. Abort on failure and always close the underlying connection.

**Migrating from upstream** — [ConnectionInterface](src/SocketTLS/ConnectionInterface.java) retains its HTTPS and WSS callbacks. Both now require the same seed, roots, DNS verification and TLS 1.2 profile as the new helpers. Older servers may stop working. Prefer BoldHTTPS for new HTTP code. WebSocket support remains experimental. [Original examples and build notes](https://github.com/wumbomumbo/SocketTLS/tree/52b31c2359edcec2c1b594bb9981fc393fb7dd2b).

## Build and update certificates

Use Debian or Ubuntu with Python 3, ca-certificates, JDK 8 and your BlackBerry SDK. Set absolute paths.

```sh
export JDK=/path/to/jdk8/bin
export API=/path/to/sdk/lib/net_rim_api.jar
./build.sh
```

Every script build reads the enabled Mozilla roots matching the families in [roots.py](roots.py) from the build computer. Keep its ca-certificates package updated. Review the SHA-256 manifest in the ZIP. A handset gets new roots when you rebuild and reinstall the app. There is no background download or on-device certificate editor.

- **Source builds** — Include `src` on the app's source path and run `python3 roots.py /path/to/app/classes` after compilation and before packaging. Use a clean classes directory. The script replaces numbered ca*.der files and ca.count.
- **Eclipse** — The library project includes [resources](resources) with 29 roots from Ubuntu ca-certificates 20261130ubuntu0.24.04.1. Refresh this snapshot with `python3 roots.py resources > roots.sha256`, review the diff, refresh Eclipse and rebuild. Eclipse alone uses the checked-in snapshot.
- **All builds** — Keep ca.count and each caN.der at the classpath root. Include the [licences and credits](CREDITS.md). Check the final CODs after shrinking.

### Can I get a certificate from Firefox?

Phone users only need to install the updated app. Developers can use desktop Firefox to identify a missing root for an HTTPS service.

1. Open the service in Firefox over a connection without certificate warnings. Follow [Mozilla's View Certificate guide](https://support.mozilla.org/en-US/kb/secure-website-certificate). Select the **root** tab at the end of the chain. Skip the website and intermediate certificates.
2. Compare the root's SHA-256 fingerprint with the build's roots.sha256, ignoring colons and letter case. If it is already present, check the phone clock, hostname and chain instead.
3. For a missing root, download the single root as PEM from the certificate viewer. Run `EXTRA_ROOT_PEM=/absolute/path/root.pem ./build.sh` and rebuild your app with the resulting JAR. Use the same variable with roots.py for source builds. Keep this setting for future builds that need the root.

The export selects an extra root only when its DER bytes match an enabled Mozilla root on the build host. A browser can also trust locally installed certificates. SocketTLS does not import those from the browser. If the check fails, update ca-certificates and investigate. Never copy a certificate onto the phone to override a failed check.

## Limits and testing

TLS 1.2 uses SNI, ECDHE, RSA or ECDSA server authentication and AES-128-GCM. The verifier checks DNS subject alternative names, validity dates, issuer signatures and a limited ordered chain to selected roots. Unsupported chains can fail even in cases where a desktop browser connects. No revocation lookup, TLS 1.3, client certificates or general path builder. This legacy code has not been independently audited. Review before using with sensitive data.

Run `./test.sh` with the build environment above, Python cryptography and GNU timeout. Tests use temporary local certificates, OpenSSL, and desktop substitutes for sockets, card access and RMS. They cover HTTPS, a raw encrypted exchange, legacy callback rejection, streaming, certificate failures, first-run setup and packaged resources.

The owner previously tested the shared components in mail and podcast apps on a **Bold 9900, OS 7.1 firmware 432**, over Wi-Fi. Gmail IMAP sign-in and inbox access worked. SMTP checks on 465 and 587 reached EHLO. The [CertificateRequest fix](https://github.com/skinnie/SocketTLS/commit/d90da004652589f36a3cabe07d7646cef93b3570) prevents error 80 on newer signature lists without adding RSA-PSS support. The combined kit still needs handset testing, including WebSockets and carrier routing.

## Credits

[stanw47/Blackberry-9930-Research](https://github.com/stanw47/Blackberry-9930-Research) documented BlackBerry OS 7 on the Bold 9930. We used that research to cross-check our findings on code signing, the boot process and browser behavior while evaluating TLS options for the Bold 9900.

Thanks to [wumbomumbo/SocketTLS](https://github.com/wumbomumbo/SocketTLS), [bcgit/bc-java](https://github.com/bcgit/bc-java), [Mozilla NSS](https://github.com/nss-dev/nss) and [skinnie/BoldMail](https://github.com/skinnie/BoldMail). See [full project credits and licence notices](CREDITS.md).
