# SocketTLS for BlackBerry OS 7.1

**Java API and library for BlackBerry app developers.** This fork of [wumbomumbo/SocketTLS](https://github.com/wumbomumbo/SocketTLS) adds a TLS 1.2 compatibility fix. Developers integrate the library into their apps. There is no standalone launcher or system-wide TLS update.

## Tested hardware and scope

**The only handset tested for this fork's fix was a BlackBerry Bold 9900 running OS 7.1, firmware build 432** (reported by the device owner). Other models, firmware builds and OS versions remain unverified.

| Environment | What was verified |
| --- | --- |
| Bold 9900 over Wi-Fi | A native mail app using the equivalent source change completed Gmail SMTP connection checks on 465 (implicit TLS) and 587 (STARTTLS). The checks reached EHLO. IMAP sign-in and inbox access on 993 also worked. |
| Desktop, JDK 8 | The [regression test](tests/CertificateRequestHashTest.java) reproduced the exception on the original code and passed with the fix. |
| Desktop, local OpenSSL server | A mail test harness using the patched TLS class completed both SMTP paths, including simulated submission with dummy credentials. |

The handset checks did not cover sending mail, carrier data (2G/3G), the WebSocket API or a separately installed library COD. The mail app compiled the TLS sources into its own build. Its IMAP and SMTP implementation is separate from this repository.

## Using the API

The [BlackBerry project descriptor](BlackBerry_App_Descriptor.xml) declares a **Library** project. The [Eclipse classpath](.classpath) targets BlackBerry JRE 7.1.0. That build target is separate from the firmware used for testing. The public [ConnectionInterface](src/SocketTLS/ConnectionInterface.java) provides `request` for HTTP requests and `connectWebSocket` for WebSocket connections. See the upstream examples below.

**Certificate validation:** The bundled [TLSSocketHandler](src/SocketTLS/TLSSocketHandler.java) checks the leaf certificate's dates and hostname but does not verify its chain to a trusted root. The mail test harness supplied its own chain verification. Use a verifying TLS client before transmitting credentials or sensitive data.

## What changed in this fork

On the Bold, a TLS 1.2 CertificateRequest (handshake type 13) triggered a local internal error 80. The legacy code interpreted the first byte of newer signature schemes such as 0x0804 as a hash ID. Its digest factory throws IllegalArgumentException for ID 8. The [fix](https://github.com/skinnie/SocketTLS/commit/d90da004652589f36a3cabe07d7646cef93b3570) limits transcript tracking to hash IDs this port implements. It preserves the existing certificate checks and does not add RSA-PSS support.

Run the regression test from the project root using JDK 8. It needs no device, network connection or account.

```sh
classes=$(mktemp -d)
javac -sourcepath src -d "$classes" tests/CertificateRequestHashTest.java
java -cp "$classes" org.bouncycastle.crypto.tls.CertificateRequestHashTest
```

## Attribution

- [wumbomumbo](https://github.com/wumbomumbo/SocketTLS) created the original BlackBerry port and API. See the [MIT licence](LICENSE).
- [The Legion of the Bouncy Castle](https://github.com/bcgit/bc-java) developed the underlying cryptography and TLS library. See the [bundled licence](src/org/bouncycastle/LICENSE.java).
- This fork adds the compatibility change, regression test and device notes. Development was AI-assisted, with physical device testing by skinnie.

## Original upstream README

---

## A library for communicating over TLS 1.0 up to 1.2 on BlackBerry OS devices

SocketTLS is a library for BlackBerry OS (7.1) devices that allows apps to communicate over TLS (up to 1.2), instead of being limited to the native TLS 1.0 support provided by the OS.

---

### How it works

This library is built on top of the legacy BouncyCastle J2ME API, which has been modified to work within the limitations of BBOS, and SocketTLS provides a premade interface for easy usage in apps. It also does not require the app to be signed, as it avoids using any restricted methods.

---

### How to build

The build process is pretty simple, in this guide we'll be going over the way I do it.

You'll want to install the [BlackBerry Eclipse Plugin](https://archive.org/download/java-for-blackberryos/Eclipse%20Plug-in/). The installer will automatically install the correct version of Eclipse for your system, you will also want to install JDK 1.6 32-Bit.

I won't go into detail on setting up everything with Eclipse, any issues you encounter you can probably fix with some googling.

Building SocketTLS should be simple as including it as a library within your project, you could also try using a packaged JAR from release, but it seems port 443 gets blocked doing that, so you should get it compiled as a COD in your app.

You may have issues with Eclipse running out of memory upon building SocketTLS, you may need to increase the default memory settings.

---

### Usage

HTTPS Example:

```java
ConnectionInterface.request(
    method,
    url,
    null,
    null,
    new ConnectionInterface.ResponseCallback() {
        public void onResponse(String response) {
            appendText(response);
        }

        public void onError(String error) {
            appendText("ERROR: " + error);
        }
    }
);
```

WSS Example:

```java
ConnectionInterface.connectWebSocket(
    url,
    new ConnectionInterface.WebSocketCallback() {

        public void onConnected() {
            appendText("WebSocket connected");
        }

        public void onMessage(String message) {
            appendText("Message: " + message);
        }

        public void onError(String error) {
            appendText("ERROR: " + error);
        }

        public void onClosed() {
            appendText("WebSocket closed");
        }
    }
);
```
---

### Notes

> This library is in early access, it may be unstable or cause slowdowns.

> This library is created specifically for BlackBerry OS 7.1, as of right now lower versions have not been tested, other devices may also be able to use this library but that is also yet to be determined.

> Artificial Intelligence was partially used in the creation of this library.

---

### Credits

Feel free to use and modify this library as per the MIT License. Credit would be appreciated :)
