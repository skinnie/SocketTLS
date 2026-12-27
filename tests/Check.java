package boldhttps;
import java.io.*;
public class Check {
    static void check(boolean ok){if(!ok)throw new AssertionError();}
    static Response body(String s)throws Exception{
        return new Response(new ByteArrayInputStream(("HTTP/1.1 200 OK\r\n"+s).getBytes("UTF-8")));
    }
    public static void main(String[] args)throws Exception{
        Response r=body("Transfer-Encoding: chunked\r\n\r\n2;x=1\r\nab\r\n1\r\nc\r\n0\r\nX: yes\r\n\r\n");
        check(r.read()==97&&r.read()==98&&r.read()==99&&r.read()==-1);
        r=body("\r\na");
        check(r.read()==97&&r.read()==-1);
        try{r=body("Content-Length: 2\r\n\r\na");r.read();r.read();throw new AssertionError();}
        catch(IOException expected){}
        try{body("Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n");throw new AssertionError();}
        catch(IOException expected){}
        System.out.println("HTTP framing tests passed");
    }
}
