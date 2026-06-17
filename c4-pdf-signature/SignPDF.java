import java.io.*;
import java.security.*;
import java.security.cert.Certificate;
import java.util.*;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.*;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class SignPDF implements SignatureInterface {

    private PrivateKey privateKey;
    private Certificate[] chain;

    public SignPDF(String p12File, String password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(new FileInputStream(p12File), password.toCharArray());

        String alias = ks.aliases().nextElement();

        privateKey = (PrivateKey) ks.getKey(alias, password.toCharArray());
        chain = ks.getCertificateChain(alias);
    }

    public byte[] sign(InputStream content) throws IOException {
        try {
            List<Certificate> certList = Arrays.asList(chain);
            CMSSignedDataGenerator gen = new CMSSignedDataGenerator();

            ContentSigner sha256Signer =
                    new JcaContentSignerBuilder("SHA256withRSA")
                            .setProvider("BC")
                            .build(privateKey);

            gen.addSignerInfoGenerator(
                    new JcaSignerInfoGeneratorBuilder(
                            new JcaDigestCalculatorProviderBuilder()
                                    .setProvider("BC")
                                    .build()
                    ).build(sha256Signer, (java.security.cert.X509Certificate) chain[0])
            );

            gen.addCertificates(new JcaCertStore(certList));

            CMSProcessableInputStream msg = new CMSProcessableInputStream(content);
            CMSSignedData signedData = gen.generate(msg, false);

            return signedData.getEncoded();

        } catch (Exception e) {
            throw new IOException(e);
        }
    }

    public static void main(String[] args) throws Exception {

        Security.addProvider(new BouncyCastleProvider());
        String inputPdf = "C4_Grupo06.pdf";
        String outputPdf = "C4_Grupo06_signed_final.pdf";
        String p12File = "diogo.p12";
        String p12Password = "123456";

        SignPDF signer = new SignPDF(p12File, p12Password);

        PDDocument document = Loader.loadPDF(new File(inputPdf));

        PDSignature signature = new PDSignature();
        signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
        signature.setSubFilter(PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED);

        signature.setName("Diogo Almeida");
        signature.setLocation("ESTG");
        signature.setReason("Compreendo e aceito as regras do trabalho prático e eventuais alterações pontuais que sejam introduzidas.");
        signature.setSignDate(Calendar.getInstance());

        document.addSignature(signature, signer);

        FileOutputStream fos = new FileOutputStream(outputPdf);
        document.saveIncremental(fos);
        document.close();
        fos.close();

        System.out.println("PDF assinado com sucesso: " + outputPdf);
    }
}

class CMSProcessableInputStream implements CMSTypedData {

    private InputStream in;

    public CMSProcessableInputStream(InputStream is) {
        this.in = is;
    }

    public Object getContent() {
        return in;
    }

    public void write(OutputStream out) throws IOException {
        byte[] buffer = new byte[8192];
        int n;
        while ((n = in.read(buffer)) > 0) {
            out.write(buffer, 0, n);
        }
    }

    public ASN1ObjectIdentifier getContentType() {
        return CMSObjectIdentifiers.data;
    }
}