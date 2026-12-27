package boldhttps;

import java.io.*;
import javax.microedition.io.*;
import javax.microedition.io.file.FileConnection;
import javax.microedition.rms.RecordStore;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.prng.EntropySource;
import org.bouncycastle.crypto.prng.RandomGenerator;
import org.bouncycastle.crypto.prng.drbg.HMacSP800DRBG;
import bcjavastub.security.SecureRandom;

// Unsigned MIDlets cannot call RIM RandomSource. Provision 384 bits once per install.
// Commit a fresh state before giving the application any random bytes.
final class SessionRandom extends SecureRandom {
    private static SessionRandom current;
    private SessionRandom(Source source){super(source);}

    static synchronized SessionRandom get()throws IOException {
        if(current!=null)return current;
        RecordStore db=null;
        try{
            db=RecordStore.openRecordStore("BoldHTTPS1",true);
            boolean initial=db.getNumRecords()==0;
            byte[] state=initial?importSeed():db.getRecord(1);
            if(state.length!=48)throw new IOException("HTTPS state damaged");
            SessionRandom rng=new SessionRandom(new Source(state));
            rng.nextBytes(state);
            if(initial)db.addRecord(state,0,state.length);
            else db.setRecord(1,state,0,state.length);
            db.closeRecordStore();
            db=null;
            current=rng;
            return rng;
        }catch(IOException e){throw e;}
        catch(Exception e){throw new IOException("Cannot store HTTPS state");}
        finally{if(db!=null)try{db.closeRecordStore();}catch(Exception ignore){}}
    }

    private static byte[] importSeed()throws IOException {
        FileConnection file=null;
        try{
            file=(FileConnection)Connector.open("file:///SDCard/BlackBerry/boldhttps.bin",Connector.READ_WRITE);
            if(!file.exists()||file.fileSize()!=48)throw new IOException();
            DataInputStream in=file.openDataInputStream();
            byte[] seed=new byte[48];
            try{in.readFully(seed);}finally{in.close();}
            file.delete();
            return seed;
        }catch(Exception e){throw new IOException("Use setup_https.html or setup_https.py on the card");}
        finally{if(file!=null)try{file.close();}catch(IOException ignored){}}
    }

    static final class Source implements RandomGenerator,EntropySource {
        private byte[] seed;
        private final HMacSP800DRBG drbg;
        Source(byte[] input){
            seed=input;
            drbg=new HMacSP800DRBG(new HMac(new SHA256Digest()),256,this,null,null);
            seed=null;
        }
        public boolean isPredictionResistant(){return false;}
        public int entropySize(){return 384;}
        public byte[] getEntropy(){
            if(seed==null)throw new IllegalStateException("Reseed required");
            return seed;
        }
        public synchronized void nextBytes(byte[] out){
            if(drbg.generate(out,null,false)<0)throw new IllegalStateException("Reseed required");
        }
        public void nextBytes(byte[] out,int offset,int len){
            byte[] tmp=new byte[len];
            nextBytes(tmp);
            System.arraycopy(tmp,0,out,offset,len);
        }
        // Never allow callers to reset the generator with a clock or application seed.
        public void addSeedMaterial(long ignored){}
        public void addSeedMaterial(byte[] ignored){}
    }
}
