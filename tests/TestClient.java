import SocketTLS.ConnectionInterface;
import boldhttps.*;
import java.io.*;
public class TestClient {
    public static void main(String[] args)throws Exception{
        NetConnection.Request request=new NetConnection.Request(Boolean.getBoolean("mobile"));
        String url="https://"+args[0];
        if(args[1].equals("legacy")){
            final java.util.concurrent.ArrayBlockingQueue<String> result =
                new java.util.concurrent.ArrayBlockingQueue<String>(1);
            ConnectionInterface.request("GET",url,null,null,new ConnectionInterface.ResponseCallback(){
                public void onResponse(String text){result.add("Unexpected success");}
                public void onError(String error){result.add(error);}
            });
            String outcome=result.poll(15,java.util.concurrent.TimeUnit.SECONDS);
            if(outcome==null||!outcome.contains("Untrusted certificate chain"))throw new AssertionError(outcome);
            return;
        }
        if(args[1].equals("get")){
            if(!BoldHTTPS.get(url+"?hello").equals("ok"))throw new AssertionError();
            return;
        }
        if(args[1].equals("post")){
            if(!BoldHTTPS.post(url,"text/plain","h\u00e9").equals("ok"))throw new AssertionError();
            return;
        }
        if(args[1].equals("raw")){
            TLSSocket socket=SocketTLS.connect(args[0],993);
            try{
                socket.getOutputStream().write("PING\r\n\r\n".getBytes("UTF-8"));
                socket.getOutputStream().flush();
                if(new DataInputStream(socket.getInputStream()).readInt()!=0x504f4e47)throw new AssertionError();
            }finally{socket.close();}
            return;
        }
        NetConnection c=null;
        try{
            c=NetConnection.open("https://"+args[0]+"/episode?id=a%2Fb",request);
            if(!args[1].equals("ok")||c.getResponseCode()!=200||c.getLength()!=1048576||
                !"audio/mpeg".equals(c.getType()))throw new AssertionError("Unexpected response");
            byte[] buf=new byte[4096];
            InputStream in=c.openInputStream();
            int n,total=0;
            while((n=in.read(buf))!=-1)total+=n;
            if(total!=1048576)throw new AssertionError("Short read");
            System.err.println("1 MiB streamed");
        }catch(IOException e){
            if(args[1].equals("ok")||e.toString().indexOf(args[1])<0)throw e;
            System.err.println("Rejected: "+e.getMessage());
        }finally{if(c!=null)c.close();}
    }
}
