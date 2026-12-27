"""Check the first-run import and RMS state rotation in the packaged client."""
import tempfile,subprocess,sys
from pathlib import Path
here=Path(__file__).resolve().parent
import os
jar=Path(os.environ['JAR']).resolve()
jdk=Path(os.environ['JDK']).resolve()
api=Path(os.environ['API']).resolve()
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    (d/'BlackBerry').mkdir()
    seed=d/'BlackBerry'/'boldhttps.bin'
    (d/'Connector.java').write_text('''package javax.microedition.io;
import java.io.*;
import java.lang.reflect.*;
import javax.microedition.io.file.FileConnection;
public class Connector implements InvocationHandler {
 public static Connection open(String u,int mode)throws IOException{
  if(!u.equals("file:///SDCard/BlackBerry/boldhttps.bin"))throw new AssertionError(u);
  return (Connection)Proxy.newProxyInstance(Connector.class.getClassLoader(),new Class[]{FileConnection.class},new Connector());
 }
 public static int tries;
 public static Connection open(String u)throws IOException{
  tries++;
  if(!u.endsWith(tries==1?":443;deviceside=true;interface=wifi":":443;interface=wifi"))throw new AssertionError();
  if(Boolean.getBoolean("denied"))throw new SecurityException();

  if(!u.startsWith("socket://"))throw new AssertionError();
  throw new IOException("Cannot open socket connection");
 }
 public Object invoke(Object o,Method m,Object[] args)throws Exception{
  String name=m.getName();
  File f=new File("BlackBerry/boldhttps.bin");
  if(name.equals("close"))return null;
  if(name.equals("exists"))return f.exists();
  if(name.equals("fileSize"))return f.length();
  if(name.equals("delete")){if(!f.delete())throw new IOException();return null;}
  if(name.equals("openDataInputStream"))return new DataInputStream(new FileInputStream(f));
  throw new AssertionError(name);
 }
}''')
    (d/'RecordStore.java').write_text('''package javax.microedition.rms;
import java.nio.file.*;
public class RecordStore {
 Path path=Paths.get("state");
 public static RecordStore openRecordStore(String name,boolean create){return new RecordStore();}
 public int getNumRecords(){return Files.exists(path)?1:0;}
 public byte[] getRecord(int i)throws Exception{return Files.readAllBytes(path);}
 public void setRecord(int id,byte[] b,int off,int len)throws Exception{Files.write(path,b);}
 public int addRecord(byte[] b,int off,int len)throws Exception{Files.write(path,b);return 1;}
 public void closeRecordStore(){}
}''')
    (d/'Setup.java').write_text('''import boldhttps.NetConnection;
class Setup{
 public static void main(String[] args)throws Exception{
  try{NetConnection.open("https://media.example/",null);throw new AssertionError();}
  catch(java.io.IOException expected){if(!expected.getMessage().contains(args[0]))throw expected;
    if(args[0].equals("TCP 443") && (javax.microedition.io.Connector.tries!=2 ||
        !expected.getMessage().contains("Direct Wi-Fi: IOException") ||
        !expected.getMessage().contains("Wi-Fi: IOException")))throw expected;
    if(Boolean.getBoolean("denied")&&javax.microedition.io.Connector.tries!=1)throw expected;}
 }
}''')
    cp=f"{d}:{jar}:{api}"
    subprocess.run([jdk/'javac','-cp',cp,'-d',d,*d.glob('*.java')],check=True)
    def check(message):
        subprocess.run([jdk/'java','-cp',cp,'Setup',message],cwd=d,check=True)
    check('setup_https.py')
    seed.write_bytes(b'wrong size')
    check('setup_https.py')
    assert seed.exists()
    seed.unlink()
    cmd=[sys.executable,here.parent/'setup_https.py',d]
    subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL)
    original=seed.read_bytes()
    assert len(original)==48
    assert subprocess.run(cmd,capture_output=True).returncode and seed.read_bytes()==original
    check('TCP 443')
    assert not seed.exists()
    state=(d/'state').read_bytes()
    check('TCP 443')
    assert len(state)==48 and state!=original and state!=(d/'state').read_bytes()
    subprocess.run([jdk/'java','-Ddenied=true','-cp',cp,'Setup','permission denied'],cwd=d,check=True)
    print('Both socket routes, permission denial, setup, invalid/missing seed, overwrite protection, deletion and restart passed')
