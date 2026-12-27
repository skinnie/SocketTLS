package boldhttps;

import java.io.*;
import java.util.Hashtable;

// One HTTP/1.x response. A connection is never reused across requests.
final class Response extends InputStream {
    private final InputStream in;
    private final Hashtable headers=new Hashtable();
    private final byte[] one=new byte[1];
    private long remaining=-1;
    private int budget=32768;
    private boolean chunked,separator,end;
    int status;
    long length=-1;

    Response(InputStream stream)throws IOException {
        in=stream;
        String s=line();
        if(!(s.startsWith("HTTP/1.1 ")||s.startsWith("HTTP/1.0 "))||s.length()<12)
            throw new IOException("Invalid HTTP response");
        status=(int)number(s.substring(9,12),10);
        while((s=line()).length()>0){
            int colon=s.indexOf(':');
            if(colon<=0)throw new IOException("Invalid HTTP header");
            String key=s.substring(0,colon).trim().toLowerCase();
            String value=s.substring(colon+1).trim();
            if(headers.put(key,value)!=null && (key.equals("content-length")||key.equals("transfer-encoding")
              ||key.equals("location")||key.equals("content-encoding")))throw new IOException("Repeated HTTP header");
        }
        String transfer=header("transfer-encoding"), encoding=header("content-encoding"),size=header("content-length");
        if(status==204||status==205){length=remaining=0;return;}
        if(encoding!=null && !encoding.toLowerCase().equals("identity"))throw new IOException("Compressed HTTP body");
        if(transfer!=null){
            if(!transfer.toLowerCase().equals("chunked")||size!=null)throw new IOException("Unsupported HTTP framing");
            chunked=true;
            remaining=0;
        }else if(size!=null)length=remaining=number(size,10);
    }

    String header(String name){return (String)headers.get(name.toLowerCase());}
    private String line()throws IOException {
        StringBuffer b=new StringBuffer();
        while(--budget>=0 && b.length()<=8192){
            int ch=in.read();
            if(ch==13 && in.read()==10)return b.toString();
            if(ch<0)throw new IOException("Short HTTP header");
            if(ch<32 && ch!=9)throw new IOException("Invalid header character");
            b.append((char)ch);
        }
        throw new IOException("HTTP headers too large");
    }
    private static long number(String s,int base)throws IOException {
        if(s.length()==0)throw new IOException("Missing size");
        long value=0;
        for(int i=0;i<s.length();i++){
            int d="0123456789abcdef".indexOf(Character.toLowerCase(s.charAt(i)));
            if(d<0||d>=base||value>(Long.MAX_VALUE-d)/base)throw new IOException("Invalid HTTP size");
            value=value*base+d;
        }
        return value;
    }
    public int read()throws IOException{return read(one,0,1)<0?-1:one[0]&255;}
    public int read(byte[] b,int off,int len)throws IOException {
        if(len==0)return 0;
        if(end)return -1;
        if(chunked && remaining==0){
            budget=8192;
            if(separator && line().length()!=0)throw new IOException("Missing chunk separator");
            separator=true;
            String s=line();
            int ext=s.indexOf(';');
            remaining=number((ext<0?s:s.substring(0,ext)).trim(),16);
            if(remaining==0){
                while(line().length()!=0){}
                end=true;
                return -1;
            }
        }
        if(remaining==0)return -1;
        if(remaining>0 && len>remaining)len=(int)remaining;
        int n=in.read(b,off,len);
        if(remaining>0){
            if(n<0)throw new IOException("Incomplete HTTP body");
            remaining-=n;
        }
        return n;
    }
    public int available()throws IOException {
        int n=in.available();
        return remaining<0||remaining>n?n:(int)remaining;
    }
    public void close()throws IOException{in.close();}
}
