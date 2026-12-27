package boldhttps;

import java.io.IOException;

/** Blocking, implicit TLS over Wi-Fi by default. */
public final class SocketTLS {
    private SocketTLS() {}

    public static TLSSocket connect(String host, int port) throws IOException {
        return connect(host, port, false);
    }

    public static TLSSocket connect(String host, int port, boolean mobile) throws IOException {
        NetConnection transport = NetConnection.transport(mobile);
        boolean success = false;
        try {
            TLSSocket socket = new TLSSocket(transport, transport.openTls(Client.dnsName(host), port));
            success = true;
            return socket;
        } finally {
            if (!success) transport.close();
        }
    }
}
