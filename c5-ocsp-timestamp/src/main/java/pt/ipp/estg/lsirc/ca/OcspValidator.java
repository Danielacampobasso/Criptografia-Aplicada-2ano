package pt.ipp.estg.lsirc.ca;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.X509ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPReqBuilder;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;

/**
 * C5.3 - Aplicação Java que valida, através do serviço OCSP, o estado de um
 *        certificado (certificado de assinatura do Cartão de Cidadão, ou o
 *        certificado TS do site www.estg.ipp.pt).
 *
 * O programa:
 *   1. Obtém o certificado a validar e o do emissor (de ficheiros ou via TLS).
 *   2. Extrai do AIA do certificado o URL do serviço OCSP.
 *   3. Constrói um pedido OCSP (OCSPReq) com um nonce aleatório.
 *   4. Envia o pedido por HTTP POST ao responder OCSP.
 *   5. Interpreta a resposta (GOOD / REVOKED / UNKNOWN) e valida o nonce.
 *   6. Grava em disco o pedido e a resposta (ocsp_request.der / ocsp_response.der),
 *      ficheiros que fazem parte da entrega do Zip e servem de input ao C5.4.
 *
 * Uso:
 *   # A partir de ficheiros locais:
 *   java -jar c5-ocsp.jar --file cert.cer issuer.cer
 *
 *   # Apanhando a cadeia por TLS (leaf = índice 0, issuer = índice 1):
 *   java -jar c5-ocsp.jar --tls www.estg.ipp.pt 443
 *
 * LSIRC - Criptografia Aplicada - Grupo 06
 */
public class OcspValidator {

    /** Pasta de saída onde gravamos pedido e resposta. */
    private static final Path OUT_DIR = Paths.get("output");

    public static void main(String[] args) {
        // Regista o provider BouncyCastle.
        Security.addProvider(new BouncyCastleProvider());

        try {
            if (args.length < 2) {
                printUsage();
                return;
            }

            X509Certificate cert;     // certificado a validar (leaf)
            X509Certificate issuer;   // certificado do emissor

            String mode = args[0];
            switch (mode) {
                case "--file": {
                    if (args.length < 3) {
                        printUsage();
                        return;
                    }
                    cert = CertUtils.loadFromFile(args[1]);
                    issuer = CertUtils.loadFromFile(args[2]);
                    break;
                }
                case "--tls": {
                    String host = args[1];
                    int port = (args.length >= 3) ? Integer.parseInt(args[2]) : 443;
                    List<X509Certificate> chain = CertUtils.fetchChainViaTls(host, port);
                    if (chain.size() < 2) {
                        throw new IllegalStateException(
                            "A cadeia TLS só tem " + chain.size() + " certificado(s); " +
                            "não é possível identificar o emissor. Use --file e forneça o emissor.");
                    }
                    cert = chain.get(0);
                    issuer = chain.get(1);
                    break;
                }
                default:
                    printUsage();
                    return;
            }

            System.out.println("== C5.3 - Validação OCSP ==");
            System.out.println("Certificado a validar : " + cert.getSubjectX500Principal());
            System.out.println("  Nº de série         : " + cert.getSerialNumber().toString(16).toUpperCase());
            System.out.println("Emissor               : " + issuer.getSubjectX500Principal());

            // 1. Descobrir o URL do responder OCSP a partir do AIA do certificado.
            String ocspUrl = extractOcspUrl(cert);
            if (ocspUrl == null) {
                throw new IllegalStateException(
                    "O certificado não contém um URL OCSP no campo Authority Information Access (AIA).");
            }
            System.out.println("Responder OCSP        : " + ocspUrl);

            // 2. Construir o pedido OCSP.
            byte[] nonce = newNonce();
            OCSPReq request = buildOcspRequest(cert, issuer, nonce);

            // 3. Gravar o pedido em disco (parte da entrega + input do C5.4).
            Files.createDirectories(OUT_DIR);
            Path reqPath = OUT_DIR.resolve("ocsp_request.der");
            Files.write(reqPath, request.getEncoded());
            System.out.println("Pedido gravado em     : " + reqPath.toAbsolutePath());

            // 4. Enviar o pedido por HTTP POST.
            byte[] responseBytes = sendOcspRequest(ocspUrl, request.getEncoded());

            // 5. Gravar a resposta em bruto (input direto do C5.4 - Timestamp).
            Path respPath = OUT_DIR.resolve("ocsp_response.der");
            Files.write(respPath, responseBytes);
            System.out.println("Resposta gravada em   : " + respPath.toAbsolutePath());

            // 6. Interpretar a resposta.
            OCSPResp ocspResp = new OCSPResp(responseBytes);
            interpretResponse(ocspResp, cert, nonce);

        } catch (Exception e) {
            System.err.println("ERRO: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Lê o URL do serviço OCSP a partir da extensão Authority Information Access.
     */
    private static String extractOcspUrl(X509Certificate cert) throws Exception {
        X509CertificateHolder holder = new JcaX509CertificateHolder(cert);
        Extension aiaExt = holder.getExtension(Extension.authorityInfoAccess);
        if (aiaExt == null) {
            return null;
        }
        AuthorityInformationAccess aia =
                AuthorityInformationAccess.getInstance(aiaExt.getParsedValue());
        for (AccessDescription ad : aia.getAccessDescriptions()) {
            // OID id-ad-ocsp identifica o serviço OCSP.
            if (X509ObjectIdentifiers.id_ad_ocsp.equals(ad.getAccessMethod())) {
                GeneralName name = ad.getAccessLocation();
                if (name.getTagNo() == GeneralName.uniformResourceIdentifier) {
                    return name.getName().toString();
                }
            }
        }
        return null;
    }

    /**
     * Constrói o OCSPReq: identifica o certificado (CertID via SHA-1 sobre o emissor)
     * e inclui um nonce para proteção contra repetição (replay).
     */
    private static OCSPReq buildOcspRequest(X509Certificate cert,
                                            X509Certificate issuer,
                                            byte[] nonce) throws Exception {
        DigestCalculatorProvider digestProv =
                new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();

        // CertID com SHA-1 (algoritmo clássico e amplamente suportado pelos responders).
        CertificateID certId = new CertificateID(
                digestProv.get(CertificateID.HASH_SHA1),
                new JcaX509CertificateHolder(issuer),
                cert.getSerialNumber());

        OCSPReqBuilder builder = new OCSPReqBuilder();
        builder.addRequest(certId);

        // Extensão nonce (id-pkix-ocsp-nonce).
        Extension nonceExt = new Extension(
                OCSPObjectIdentifiers.id_pkix_ocsp_nonce,
                false,
                nonce);
        builder.setRequestExtensions(
                new org.bouncycastle.asn1.x509.Extensions(nonceExt));

        // Pedido não assinado (não é exigido pela maioria dos responders).
        return builder.build();
    }

    /** Gera um nonce aleatório de 16 bytes, codificado como OCTET STRING DER. */
    private static byte[] newNonce() throws Exception {
        byte[] raw = new byte[16];
        new SecureRandom().nextBytes(raw);
        return new org.bouncycastle.asn1.DEROctetString(raw).getEncoded();
    }

    /**
     * Envia o pedido OCSP por HTTP POST com Content-Type application/ocsp-request
     * e devolve os bytes da resposta.
     */
    private static byte[] sendOcspRequest(String url, byte[] request) throws Exception {
        HttpURLConnection con = (HttpURLConnection) new URL(url).openConnection();
        con.setRequestMethod("POST");
        con.setDoOutput(true);
        con.setRequestProperty("Content-Type", "application/ocsp-request");
        con.setRequestProperty("Accept", "application/ocsp-response");
        con.setConnectTimeout(15000);
        con.setReadTimeout(15000);

        try (OutputStream os = con.getOutputStream()) {
            os.write(request);
        }

        int code = con.getResponseCode();
        if (code != HttpURLConnection.HTTP_OK) {
            throw new IllegalStateException("Responder OCSP devolveu HTTP " + code);
        }
        try (var in = con.getInputStream()) {
            return in.readAllBytes();
        }
    }

    /**
     * Interpreta o OCSPResp: verifica o estado da resposta, o estado do certificado
     * (GOOD / REVOKED / UNKNOWN) e confirma que o nonce devolvido coincide.
     */
    private static void interpretResponse(OCSPResp ocspResp,
                                          X509Certificate cert,
                                          byte[] sentNonce) throws Exception {
        System.out.println();
        System.out.println("== Resposta OCSP ==");

        int status = ocspResp.getStatus();
        if (status != OCSPResp.SUCCESSFUL) {
            System.out.println("Estado da resposta: NÃO bem-sucedido (código " + status + ")");
            return;
        }
        System.out.println("Estado da resposta: SUCCESSFUL");

        BasicOCSPResp basic = (BasicOCSPResp) ocspResp.getResponseObject();

        // Verificar nonce (proteção replay): deve coincidir com o enviado.
        Extension respNonce =
                basic.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
        if (respNonce != null) {
            byte[] received = respNonce.getExtnValue().getOctets();
            boolean ok = java.util.Arrays.equals(received, sentNonce);
            System.out.println("Nonce coincide    : " + (ok ? "SIM" : "NÃO (possível replay!)"));
        } else {
            System.out.println("Nonce coincide    : (responder não devolveu nonce)");
        }

        System.out.println("Resposta produzida: " + basic.getProducedAt());

        for (SingleResp single : basic.getResponses()) {
            BigInteger serial = single.getCertID().getSerialNumber();
            CertificateStatus certStatus = single.getCertStatus();

            String estado;
            if (certStatus == CertificateStatus.GOOD) {
                estado = "GOOD (válido / não revogado)";
            } else if (certStatus instanceof RevokedStatus) {
                RevokedStatus revoked = (RevokedStatus) certStatus;
                Date revTime = revoked.getRevocationTime();
                estado = "REVOKED (revogado em " + revTime + ")";
            } else if (certStatus instanceof UnknownStatus) {
                estado = "UNKNOWN (o responder não conhece este certificado)";
            } else {
                estado = "INDETERMINADO";
            }

            System.out.println("Certificado série " + serial.toString(16).toUpperCase()
                    + " -> " + estado);
            System.out.println("  thisUpdate: " + single.getThisUpdate());
            if (single.getNextUpdate() != null) {
                System.out.println("  nextUpdate: " + single.getNextUpdate());
            }
        }
    }

    private static void printUsage() {
        System.out.println("Uso:");
        System.out.println("  java -jar c5-ocsp.jar --file <cert.cer> <issuer.cer>");
        System.out.println("  java -jar c5-ocsp.jar --tls  <host> [porta=443]");
        System.out.println();
        System.out.println("Exemplos:");
        System.out.println("  java -jar c5-ocsp.jar --tls www.estg.ipp.pt 443");
        System.out.println("  java -jar c5-ocsp.jar --file cc_assinatura.cer cc_subca.cer");
    }
}
