package pt.ipp.estg.lsirc.ca;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.URL;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/**
 * Utilitários para obter certificados X.509.
 *
 * Suporta dois modos (ver OcspValidator):
 *   - a partir de ficheiros locais (.cer / .crt / .pem / .der)
 *   - ligando por TLS a um host e extraindo a cadeia apresentada pelo servidor
 *
 * LSIRC - Criptografia Aplicada - C5 - Grupo 06
 */
public final class CertUtils {

    private CertUtils() { }

    /**
     * Lê um certificado X.509 de um ficheiro (aceita PEM ou DER).
     */
    public static X509Certificate loadFromFile(String path) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (InputStream in = new FileInputStream(path)) {
            return (X509Certificate) cf.generateCertificate(in);
        }
    }

    /**
     * Liga por TLS ao host indicado e devolve a cadeia de certificados
     * apresentada pelo servidor (índice 0 = certificado do servidor / leaf).
     *
     * Nota: usamos a cadeia tal como o servidor a envia; o emissor é, tipicamente,
     * o segundo certificado (índice 1).
     */
    public static List<X509Certificate> fetchChainViaTls(String host, int port) throws Exception {
        List<X509Certificate> chain = new ArrayList<>();

        // Trust manager permissivo: o objetivo aqui é APENAS obter os certificados
        // que o servidor apresenta, para os validar depois via OCSP. Não estamos a
        // confiar na ligação para transferir dados sensíveis, por isso evitamos que
        // o handshake falhe com "PKIX path building failed" quando a cadeia não é
        // reconhecida pela truststore do Java.
        TrustManager[] acceptAll = new TrustManager[] {
            new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) { }
                public void checkServerTrusted(X509Certificate[] c, String a) { }
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }
        };

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, acceptAll, new java.security.SecureRandom());
        SSLSocketFactory factory = ctx.getSocketFactory();

        try (SSLSocket socket = (SSLSocket) factory.createSocket(host, port)) {
            // Ativar SNI explicitamente, para o servidor enviar o certificado certo.
            SSLParameters params = socket.getSSLParameters();
            params.setServerNames(java.util.Collections.singletonList(
                    new javax.net.ssl.SNIHostName(host)));
            socket.setSSLParameters(params);

            socket.startHandshake();
            Certificate[] certs = socket.getSession().getPeerCertificates();
            for (Certificate c : certs) {
                if (c instanceof X509Certificate) {
                    chain.add((X509Certificate) c);
                }
            }
        }
        if (chain.isEmpty()) {
            throw new IllegalStateException("O servidor não apresentou certificados X.509.");
        }
        return chain;
    }

    /**
     * Faz download de um certificado a partir de um URL (ex.: o URL de "CA Issuers"
     * presente no AIA). Útil quando não temos o certificado do emissor localmente.
     */
    public static X509Certificate downloadCert(String url) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        URL u = new URL(url);
        try (InputStream in = u.openStream()) {
            return (X509Certificate) cf.generateCertificate(in);
        }
    }
}
