package boldhttps;

import java.io.*;

/** Blocking helpers for small UTF-8 responses. Use NetConnection for streaming. */
public final class BoldHTTPS {
    private static final int LIMIT = 256 * 1024;
    private BoldHTTPS() {}

    public static String get(String url) throws IOException {
        return read(NetConnection.open(url, null));
    }

    public static String post(String url, String contentType, String text) throws IOException {
        if (contentType == null || contentType.length() == 0 || text == null)
            throw new IOException("POST needs a content type and body");
        for (int i = 0; i < contentType.length(); i++) {
            char c = contentType.charAt(i);
            if (c < 32 || c > 126) throw new IOException("Invalid content type");
        }
        return read(NetConnection.open(url, null, text.getBytes("UTF-8"), contentType));
    }

    private static String read(NetConnection connection) throws IOException {
        try {
            int status = connection.getResponseCode();
            if (status < 200 || status >= 300) throw new IOException("HTTP " + status);
            if (connection.getLength() > LIMIT) throw new IOException("Response exceeds 256 KiB");
            InputStream in = connection.openInputStream();
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            byte[] buf = new byte[2048];
            int n;
            while ((n = in.read(buf)) != -1) {
                if (body.size() + n > LIMIT) throw new IOException("Response exceeds 256 KiB");
                body.write(buf, 0, n);
            }
            return new String(body.toByteArray(), "UTF-8");
        } finally {
            connection.close();
        }
    }
}
