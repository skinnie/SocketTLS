package boldhttps;

import java.io.*;
import javax.microedition.io.*;
import org.bouncycastle.crypto.tls.TlsClientProtocol;

public final class NetConnection implements Connection {
    public static final class Request {
        private final boolean mobile;
        public Request(){this(false);}
        public Request(boolean useMobile){mobile=useMobile;}
        public boolean mobile(){return mobile;}
        private boolean cancelled;
        private NetConnection active;
        private synchronized void attach(NetConnection next)throws IOException {
            if(cancelled)throw new IOException("Cancelled");
            active=next;
        }
        public synchronized void cancel(){
            cancelled=true;
            final NetConnection old=active;
            active=null;
            if(old!=null)new Thread(){public void run(){old.close();}}.start();
        }
    }

    private final String url;
    private StreamConnection socket;
    private InputStream input;
    private OutputStream output;
    private Response response;
    private volatile boolean closed;
    private final boolean mobile;
    private NetConnection(String address,boolean useMobile){url=address;mobile=useMobile;}

    public static NetConnection open(String url,Request request)throws IOException {
        return open(url,request,null,null);
    }

    static NetConnection open(String url,Request request,byte[] body,String type)throws IOException {
        if(!url.startsWith("https://"))throw new IOException("HTTPS required");
        NetConnection c=new NetConnection(url,request!=null&&request.mobile());
        if(request!=null)request.attach(c);
        boolean success=false;
        try{
            c.secure(body,type);
            c.check();
            success=true;
            return c;
        }finally{if(!success)c.close();}
    }
    private void check()throws IOException{if(closed)throw new IOException("Cancelled");}

    private static String reason(Exception e){
        String name=e.getClass().getName();
        return name.substring(name.lastIndexOf('.')+1);
    }

    private String route="";
    public String route(){return route;}

    private void connect(String host,int port)throws IOException {
        String address="socket://"+host+":"+port;
        String attempts="";
        for(int i=0;i<(mobile?1:2);i++){
            check();
            route=mobile?"Mobile data":i==0?"Direct Wi-Fi":"Wi-Fi";
            try{
                // Use the carrier TCP/IP settings only on an explicit mobile request.
                String suffix=mobile?";deviceside=true":i==0?";deviceside=true;interface=wifi":";interface=wifi";
                socket=(StreamConnection)Connector.open(address+suffix);
                break;
            }catch(SecurityException denied){
                throw new IOException("TCP "+port+" permission denied ("+route+")");
            }catch(IOException failure){
                attempts+="\n"+route+": "+reason(failure);
            }catch(IllegalArgumentException invalid){
                attempts+="\n"+route+": "+reason(invalid);
            }
        }
        check();
        if(socket==null)throw new IOException("TCP "+port+" open failed"+attempts);
        try{
            input=socket.openInputStream();
            output=socket.openOutputStream();
        }catch(SecurityException denied){
            throw new IOException("TCP "+port+" stream permission denied");
        }catch(IOException failure){
            throw new IOException("TCP "+port+" streams: "+reason(failure));
        }
    }

    static NetConnection transport(boolean mobile){
        return new NetConnection(null,mobile);
    }

    TlsClientProtocol openTls(String host,int port)throws IOException {
        if(port<1||port>65535)throw new IOException("Invalid port");
        SessionRandom random=SessionRandom.get();
        check();
        connect(host,port);
        check();
        TlsClientProtocol tls=Client.handshake(host,input,output,random);
        check();
        return tls;
    }

    private void secure(byte[] body,String type)throws IOException {
        int split=8;
        while(split<url.length() && url.charAt(split)!='/' && url.charAt(split)!='?')split++;
        String authority=url.substring(8,split);
        if(authority.endsWith(":443"))authority=authority.substring(0,authority.length()-4);
        String host=Client.dnsName(authority);
        String target=url.substring(split);
        if(!target.startsWith("/"))target="/"+target;
        for(int i=0;i<target.length();i++){
            char ch=target.charAt(i);
            if(ch<=32||ch>=127||ch=='#')throw new IOException("URL must be escaped and fragment-free");
        }
        TlsClientProtocol tls=openTls(host,443);
        String headers=(body==null?"GET ":"POST ")+target+" HTTP/1.1\r\nHost: "+host
            +"\r\nUser-Agent: SocketTLS/1.0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
            +(body==null?"":"Content-Type: "+type+"\r\nContent-Length: "+body.length+"\r\n")+"\r\n";
        OutputStream out=tls.getOutputStream();
        out.write(headers.getBytes("UTF-8"));
        if(body!=null)out.write(body);
        out.flush();
        response=new Response(tls.getInputStream());
    }

    public String getURL(){return url;}
    public int getResponseCode(){return response.status;}
    public String getHeaderField(String name){return response.header(name);}
    public String getType(){return response.header("content-type");}
    public long getLength(){return response.length;}
    public synchronized InputStream openInputStream()throws IOException {
        check();
        return response;
    }
    public synchronized void close(){
        closed=true;
        try{if(socket!=null)socket.close();}catch(Exception ignored){}
        try{if(output!=null)output.close();}catch(Exception ignored){}
        try{if(input!=null)input.close();}catch(Exception ignored){}
    }
}
