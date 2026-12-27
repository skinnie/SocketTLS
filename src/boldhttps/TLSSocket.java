package boldhttps;

import java.io.InputStream;
import java.io.OutputStream;
import javax.microedition.io.Connection;
import org.bouncycastle.crypto.tls.TlsClientProtocol;

public final class TLSSocket implements Connection {
    private final NetConnection transport;
    private final TlsClientProtocol tls;

    TLSSocket(NetConnection transport, TlsClientProtocol tls) {
        this.transport = transport;
        this.tls = tls;
    }

    public InputStream getInputStream() { return tls.getInputStream(); }
    public OutputStream getOutputStream() { return tls.getOutputStream(); }
    public void close() {
        try { tls.close(); } catch (Exception ignored) {}
        finally { transport.close(); }
    }
}
