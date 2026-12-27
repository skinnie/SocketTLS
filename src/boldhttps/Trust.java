package boldhttps;

import java.io.*;
import java.util.Date;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.crypto.tls.Certificate;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.bc.*;

// Deliberately narrow server profile. Reject unsupported constraints instead of ignoring them.
final class Trust {
    private static void require(boolean valid,String why)throws IOException {
        if(!valid)throw new IOException(why);
    }

    private static boolean matches(String host,String pattern) {
        pattern=pattern.toLowerCase();
        if(pattern.equals(host))return true;
        int dot=host.indexOf('.');
        return dot>0 && pattern.startsWith("*.") && pattern.indexOf('.',2)>2
            && host.substring(dot).equals(pattern.substring(1));
    }

    private static void identity(Extensions ex,String host)throws IOException {
        GeneralNames names=GeneralNames.fromExtensions(ex,Extension.subjectAlternativeName);
        if(names!=null){
            GeneralName[] list=names.getNames();
            for(int i=0;i<list.length;i++){
                if(list[i].getTagNo()==GeneralName.dNSName &&
                    matches(host,DERIA5String.getInstance(list[i].getName()).getString()))return;
            }
        }
        throw new IOException("Certificate hostname mismatch");
    }

    private static void check(X509CertificateHolder c,int depth,Date now)throws IOException {
        require(c.isValidOn(now),"Certificate dates invalid. Check clock");
        Extensions ex=c.getExtensions();
        require(ex!=null,"Missing X509 extensions");
        ASN1ObjectIdentifier[] ids=ex.getCriticalExtensionOIDs();
        for(int i=0;i<ids.length;i++){
            ASN1ObjectIdentifier id=ids[i];
            require(id.equals(Extension.basicConstraints)||id.equals(Extension.keyUsage)
                ||id.equals(Extension.extendedKeyUsage)||id.equals(Extension.subjectAlternativeName),
                "Unsupported critical certificate extension");
        }
        require(ex.getExtension(Extension.nameConstraints)==null &&
            ex.getExtension(Extension.policyConstraints)==null &&
            ex.getExtension(Extension.policyMappings)==null &&
            ex.getExtension(Extension.inhibitAnyPolicy)==null,"Unsupported CA constraint");
        BasicConstraints basic=BasicConstraints.fromExtensions(ex);
        if(depth>0){
            require(basic!=null && basic.isCA(),"Issuer is not a CA");
            require(basic.getPathLenConstraint()==null ||
                basic.getPathLenConstraint().intValue()>=depth-1,"CA path length exceeded");
        }else require(basic==null || !basic.isCA(),"Server certificate is a CA");
        KeyUsage usage=KeyUsage.fromExtensions(ex);
        require(usage==null || usage.hasUsages(depth==0?KeyUsage.digitalSignature:KeyUsage.keyCertSign),
            "Wrong certificate key usage");
        ExtendedKeyUsage eku=ExtendedKeyUsage.fromExtensions(ex);
        require(eku==null || eku.hasKeyPurposeId(KeyPurposeId.id_kp_serverAuth),"Wrong certificate purpose");
        SubjectPublicKeyInfo k=c.getSubjectPublicKeyInfo();
        String alg=k.getAlgorithm().getAlgorithm().getId();
        if(alg.equals("1.2.840.113549.1.1.1")){
            int bits=org.bouncycastle.asn1.pkcs.RSAPublicKey.getInstance(k.parsePublicKey()).getModulus().bitLength();
            require(bits>=2048 && bits<=4096,"Unsupported RSA key size");
        }else{
            require(alg.equals("1.2.840.10045.2.1"),"Unsupported key type");
            String curve=ASN1ObjectIdentifier.getInstance(k.getAlgorithm().getParameters()).getId();
            require(curve.equals("1.2.840.10045.3.1.7") || curve.equals("1.3.132.0.34"),"Unsupported EC curve");
        }
    }

    private static boolean issued(X509CertificateHolder c,X509CertificateHolder ca)throws Exception {
        if(!c.getIssuer().equals(ca.getSubject()))return false;
        String id=c.getSignatureAlgorithm().getAlgorithm().getId();
        boolean rsa=id.equals("1.2.840.113549.1.1.11")||id.equals("1.2.840.113549.1.1.12")||id.equals("1.2.840.113549.1.1.13");
        boolean ec=id.equals("1.2.840.10045.4.3.2")||id.equals("1.2.840.10045.4.3.3")||id.equals("1.2.840.10045.4.3.4");
        require(rsa||ec,"Unsupported certificate signature");
        DefaultDigestAlgorithmIdentifierFinder f=new DefaultDigestAlgorithmIdentifierFinder();
        BcContentVerifierProviderBuilder builder;
        if(rsa)builder=new BcRSAContentVerifierProviderBuilder(f);
        else builder=new BcECContentVerifierProviderBuilder(f);
        return c.isSignatureValid(builder.build(ca));
    }

    private static byte[] resource(String path)throws IOException {
        InputStream in=Trust.class.getResourceAsStream(path);
        require(in!=null,"CA bundle missing");
        try{
            ByteArrayOutputStream data=new ByteArrayOutputStream();
            byte[] buf=new byte[512];
            int n;
            while((n=in.read(buf))!=-1)data.write(buf,0,n);
            return data.toByteArray();
        }finally{in.close();}
    }

    static void verify(Certificate chain,String host)throws IOException {
        try{
            require(chain!=null && !chain.isEmpty() && chain.getLength()<=8,"Invalid certificate chain");
            Date now=new Date();
            int count=resource("/ca.count")[0]&255;
            X509CertificateHolder c=new X509CertificateHolder(chain.getCertificateAt(0));
            check(c,0,now);
            identity(c.getExtensions(),host);
            for(int i=1;i<=chain.getLength();i++){
                if(i<chain.getLength()){
                    X509CertificateHolder parent=new X509CertificateHolder(chain.getCertificateAt(i));
                    // A cross-signed or self-signed copy of a trusted root may be sent.
                    if(!parent.getIssuer().equals(parent.getSubject()) && i+1<chain.getLength()){
                        check(parent,i,now);
                        require(issued(c,parent),"Invalid intermediate signature");
                        c=parent;
                        continue;
                    }
                }
                for(int j=0;j<count;j++){
                    X509CertificateHolder root=new X509CertificateHolder(resource("/ca"+j+".der"));
                    if(c.getIssuer().equals(root.getSubject())){
                        check(root,i,now);
                        if(issued(c,root))return;
                    }
                }
                if(i<chain.getLength()){
                    X509CertificateHolder parent=new X509CertificateHolder(chain.getCertificateAt(i));
                    check(parent,i,now);
                    require(issued(c,parent),"Invalid intermediate signature");
                    c=parent;
                }
            }
            throw new IOException("Untrusted certificate chain");
        }catch(IOException e){throw e;}
        catch(Exception e){throw new IOException("Certificate validation failed");}
    }
}
