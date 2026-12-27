package boldhttps;

import java.io.*;
import java.util.*;
import org.bouncycastle.crypto.tls.*;

public class Client extends DefaultTlsClient implements TlsAuthentication {
    public static String dnsName(String authority)throws IOException {
        String host=authority.toLowerCase();
        int last=host.lastIndexOf('.');
        if(last<=0||last>=host.length()-1||host.length()>253||host.charAt(last+1)<'a'||host.charAt(last+1)>'z')
            throw new IOException("HTTPS needs a DNS hostname");
        int label=0;
        for(int i=0;i<host.length();i++){
            char ch=host.charAt(i);
            if(ch=='.'){
                if(label==0||host.charAt(i-1)=='-')throw new IOException("Invalid DNS name");
                label=0;
            }else{
                if(!((ch>='a'&&ch<='z')||(ch>='0'&&ch<='9')||(ch=='-'&&label>0))||++label>63)
                    throw new IOException("Invalid DNS name or port");
            }
        }
        if(host.endsWith("-"))throw new IOException("Invalid DNS name");
        return host;
    }

    public static void randomBytes(byte[] bytes)throws IOException {
        SessionRandom.get().nextBytes(bytes);
    }

    // For an existing stream pair, e.g. after a successful SMTP STARTTLS reply.
    public static TlsClientProtocol handshake(String host,InputStream in,OutputStream out)throws IOException {
        return handshake(dnsName(host),in,out,SessionRandom.get());
    }

    static TlsClientProtocol handshake(String host,InputStream in,OutputStream out,SessionRandom random)throws IOException {
        TlsClientProtocol tls=new TlsClientProtocol(in,out,random);
        Client client=new Client(host);
        try{tls.connect(client);}
        catch(Exception e){throw new IOException(client.failure!=null?client.failure:"TLS 1.2 handshake failed");}
        return tls;
    }

    private final String host;
    String failure;
    Client(String host){this.host=host;}
    public ProtocolVersion getMinimumVersion(){return ProtocolVersion.TLSv12;}
    public int[] getCipherSuites(){
        return new int[]{CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                         CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256};
    }
    public Hashtable getClientExtensions()throws IOException {
        Hashtable ext=super.getClientExtensions();
        if(ext==null)ext=new Hashtable();
        Vector names=new Vector();
        names.addElement(new ServerName((short)0,host));
        ext.put(TlsExtensionsUtils.EXT_server_name,
            TlsExtensionsUtils.createServerNameExtension(new ServerNameList(names)));
        return ext;
    }
    public TlsAuthentication getAuthentication(){return this;}
    public final void notifyServerCertificate(Certificate chain)throws IOException {
        try{Trust.verify(chain,host);}
        catch(IOException e){failure=e.getMessage();throw e;}
    }
    public TlsCredentials getClientCredentials(CertificateRequest r){return null;}
}
