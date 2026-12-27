package org.bouncycastle.crypto.tls;

import java.io.ByteArrayInputStream;
import java.util.Vector;

/**
 * Desktop regression test. Run from the repository root with JDK 8:
 * classes=$(mktemp -d)
 * javac -sourcepath src -d "$classes" tests/CertificateRequestHashTest.java
 * java -cp "$classes" org.bouncycastle.crypto.tls.CertificateRequestHashTest
 */
public final class CertificateRequestHashTest
{
    public static void main(String[] args) throws Exception
    {
        // TLS 1.2 signature list: ECDSA/SHA-256, RSA-PSS, RSA/SHA-384, private use.
        byte[] list = { 0, 8, 4, 3, 8, 4, 5, 1, (byte)0xFE, 1 };
        Vector algorithms = TlsUtils.parseSupportedSignatureAlgorithms(false,
            new ByteArrayInputStream(list));
        DeferredHash hash = new DeferredHash();
        TlsUtils.trackHashAlgorithms(hash, algorithms);
        hash.sealHashAlgorithms();
        if (hash.getFinalHash(HashAlgorithm.sha256).length != 32
            || hash.getFinalHash(HashAlgorithm.sha384).length != 48)
        {
            throw new AssertionError("Expected both supported transcript hashes");
        }
    }
}
