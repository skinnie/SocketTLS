# Credits and redistribution

- [wumbomumbo/SocketTLS](https://github.com/wumbomumbo/SocketTLS/tree/52b31c2359edcec2c1b594bb9981fc393fb7dd2b) provided the original BlackBerry API, Java ME port, compatibility classes and modified Bouncy Castle sources. Copyright © 2025 wumbomumbo. [MIT licence](LICENSE).
- [bcgit/bc-java](https://github.com/bcgit/bc-java) by The Legion of the Bouncy Castle provided the underlying cryptography and TLS implementation. This tree uses the legacy sources carried by SocketTLS. [Original notice](src/org/bouncycastle/LICENSE.java) and [plain text copy](licenses/BouncyCastle.txt).
- BoldHTTPS grew out of skinnie's Bold Podcasts work. Its streaming HTTP reader, client, verifier, setup tools, root selection and desktop fixtures are integrated here. [skinnie/BoldMail](https://github.com/skinnie/BoldMail) used the shared client and informed the TLS 1.2 CertificateRequest fix and direct socket support. Device testing by skinnie. Development was AI-assisted.
- Mozilla Contributors maintain the [NSS trust data](https://github.com/nss-dev/nss/blob/master/lib/ckfw/builtins/certdata.txt). The selected DER certificates in resources come from the Mozilla files in Ubuntu ca-certificates 20261130ubuntu0.24.04.1. See [MPL 2.0](licenses/MPL-2.0.txt), [fingerprints](roots.sha256) and [conversion script](roots.py). New builds use the build host's enabled selection.
- [nikita36078/J2ME_Docs](https://github.com/nikita36078/J2ME_Docs) hosted the BlackBerry API documentation consulted during BoldHTTPS development.
- The inherited Bouncy Castle source comments acknowledge [bitcoin/secp256k1](https://github.com/bitcoin/secp256k1) and Gregory Maxwell in ECDSASigner, and [floodyberry/poly1305-donna](https://github.com/floodyberry/poly1305-donna) in Poly1305.
- Desktop tests use [pyca/cryptography](https://github.com/pyca/cryptography) and [OpenSSL](https://github.com/openssl/openssl) through Python. These test tools are external to the handset library.

Keep this file, LICENSE and licenses/ with redistributed apps. Include the root manifest from the actual build. The BlackBerry SDK is supplied separately.
