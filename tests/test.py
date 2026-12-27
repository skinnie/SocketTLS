"""Use the compiled CLDC client with in-memory TLS records and ephemeral local CAs."""
import datetime as dt, ssl,  subprocess, tempfile, sys
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,ec
here=Path(__file__).resolve().parent
import os
jar=Path(os.environ['JAR']).resolve()
jdk=Path(os.environ['JDK']).resolve()
api=Path(os.environ['API']).resolve()
now=dt.datetime.now(dt.timezone.utc)
day=dt.timedelta(days=1)
def issue(name,key,parent=None,ca=True,expired=False):
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
    issuer,signer=(parent[0].subject,parent[1]) if parent else (subject,key)
    b=(x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
       .serial_number(x509.random_serial_number()).public_key(key.public_key())
       .not_valid_before(now-2*day).not_valid_after(now-day if expired else now+day)
       .add_extension(x509.BasicConstraints(ca,None),critical=True))
    if not ca:
        b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName('media.example')]),False)
        b=b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
    return b.sign(signer,hashes.SHA384()),key
def run(d,kind,scenario,mobile=False):
    def key():
        return rsa.generate_private_key(65537,2048) if kind=='RSA' else ec.generate_private_key(ec.SECP256R1())
    root=issue('Test CA',key())
    mid=issue('Test Issuer',key(),root,ca=scenario!='Issuer is not a CA')
    leaf=issue('media.example',key(),mid,False,scenario=='dates invalid')
    trusted=issue('Test CA',key()) if scenario in ('Untrusted','legacy') else root
    (d/'ca.count').write_bytes(bytes([1]))
    (d/'ca0.der').write_bytes(trusted[0].public_bytes(serialization.Encoding.DER))
    pem=serialization.Encoding.PEM
    (d/'cert').write_bytes(leaf[0].public_bytes(pem)+mid[0].public_bytes(pem))
    (d/'key').write_bytes(leaf[1].private_bytes(pem,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers('ECDHE-'+kind+'-AES128-GCM-SHA256')
    if kind=='RSA':ctx.verify_mode=ssl.CERT_OPTIONAL
    ctx.load_cert_chain(d/'cert',d/'key')
    names=[]
    ctx.set_servername_callback(lambda s,n,c:names.append(n))
    incoming,outgoing=ssl.MemoryBIO(),ssl.MemoryBIO()
    server=ctx.wrap_bio(incoming,outgoing,server_side=True)
    host='wrong.example' if scenario=='hostname mismatch' else 'media.example'
    print(kind,scenario,"mobile" if mobile else "Wi-Fi",flush=True)
    proc=subprocess.Popen([jdk/'java','-Dport='+('993' if scenario=='raw' else '443'),'-Dmobile='+str(mobile).lower(),'-Dretry='+str(kind=='ECDSA' and not mobile).lower(),'-cp',cp,'TestClient',host,scenario],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    def step(fn):
        while True:
            try:
                result=fn()
                if outgoing.pending:
                    proc.stdin.write(outgoing.read())
                    proc.stdin.flush()
                return result
            except ssl.SSLWantReadError:
                if outgoing.pending:
                    proc.stdin.write(outgoing.read())
                    proc.stdin.flush()
                data=proc.stdout.read1(65536)
                if not data:raise EOFError()
                incoming.write(data)
    try:
        step(server.do_handshake)
        assert names==[host]
        req=b''
        while b'\r\n\r\n' not in req:req+=step(lambda:server.read(2048))
        if scenario=='raw':
            assert req==b'PING\r\n\r\n'
            step(lambda:server.write(b'PONG'))
            return
        if scenario=='post':
            headers,body=req.split(b'\r\n\r\n',1)
            assert headers.startswith(b'POST / HTTP/1.1\r\n')
            assert b'Content-Type: text/plain' in headers and b'Content-Length: 3' in headers
            while len(body)<3:body+=step(lambda:server.read(2048))
            assert body=='h\u00e9'.encode()
            step(lambda:server.write(b'HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n'))
            return
        if scenario=='get':
            assert req.startswith(b'GET /?hello HTTP/1.1\r\n')
            step(lambda:server.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'))
            return
        assert b'GET /episode?id=a%2Fb HTTP/1.1\r\nHost: media.example\r\n' in req
        step(lambda:server.write(b'HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: 1048576\r\n\r\n'))
        for i in range(128):step(lambda:server.write(bytes(8192)))
    except (ssl.SSLError,EOFError,BrokenPipeError) as e:
        if scenario=='ok':print('Server:',e,flush=True)
    finally:
        proc.stdin.close()
        assert proc.wait(timeout=10)==0
    assert names==[host]
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    (d/'Connector.java').write_text("""package javax.microedition.io;
import java.io.*;
public class Connector{
 private static int attempts;
 public static Connection open(String u,int mode,boolean timeout)throws IOException{
  if(mode!=3||!timeout)throw new AssertionError(u);
  if(Boolean.getBoolean("deny"))throw new SecurityException();
  return open(u);
 }
 public static Connection open(String u)throws IOException{
  attempts++;
  if(Boolean.getBoolean("mobile")){
   if(attempts!=1||!u.equals("socket://media.example:443;deviceside=true"))throw new AssertionError(u);
  }else{
  if(!u.endsWith(":"+System.getProperty("port")+(attempts==1?";deviceside=true;interface=wifi":";interface=wifi")))throw new AssertionError(u);
  if(attempts==1 && Boolean.getBoolean("retry"))throw new IOException("Cannot open socket connection");

  if(!u.startsWith("socket://")||!u.endsWith(";interface=wifi"))throw new AssertionError();

  }
  return new SocketConnection(){
   public String getAddress(){throw new AssertionError();}
   public int getPort(){throw new AssertionError();}
   public String getLocalAddress(){throw new AssertionError();}
   public int getLocalPort(){throw new AssertionError();}
   public void setSocketOption(byte option,int value){throw new AssertionError();}
   public int getSocketOption(byte option){throw new AssertionError();}
   public void close()throws IOException{}
   public InputStream openInputStream()throws IOException{return System.in;}
   public OutputStream openOutputStream()throws IOException{return System.out;}
   public DataInputStream openDataInputStream(){throw new AssertionError();}
   public DataOutputStream openDataOutputStream(){throw new AssertionError();}
  };
 }
 public static Connection open(String u,int mode){throw new AssertionError();}
}""")
    (d/'RecordStore.java').write_text("""package javax.microedition.rms;
public class RecordStore{
 public static RecordStore openRecordStore(String name,boolean create){
  if(Boolean.getBoolean("tcp"))throw new AssertionError("TCP touched seed");
  return new RecordStore();
 }
 public int getNumRecords(){return 1;}
 public byte[] getRecord(int i){return new java.security.SecureRandom().generateSeed(48);}
 public void setRecord(int id,byte[] b,int off,int len){}
 public void closeRecordStore(){}
}""")
    cp=f'{d}:{jar}:{api}'
    subprocess.run([jdk/'javac','-cp',cp,'-d',d,here/'TestClient.java',here/'Check.java',d/'Connector.java',d/'RecordStore.java'],check=True)
    subprocess.run([jdk/'java','-cp',cp,'boldhttps.Check'],check=True)
    for scenario in ('post','get','raw','legacy'):run(d,'RSA',scenario)
    for alg in ('RSA','ECDSA'):run(d,alg,'ok')
    for why in ('hostname mismatch','dates invalid','Untrusted','Issuer is not a CA'):run(d,'ECDSA',why)
    run(d,"RSA","ok",True)
