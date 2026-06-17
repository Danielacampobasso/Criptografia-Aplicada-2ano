package pt.ipp.estg.lsirc.ca;

import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;

import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Security;

/**
 * C5.4 - Aplica um Timestamp (carimbo temporal) à resposta OCSP obtida no C5.3,
 *        utilizando um serviço TSA (Time Stamping Authority).
 *
 * O enunciado refere a TSA do Cartão de Cidadão. Como o endereço/serviço da TSA
 * é configurável (e pode variar), o URL da TSA é passado por argumento, com um
 * valor por omissão indicado em README.md. O fluxo é independente da TSA escolhida.
 *
 * O programa:
 *   1. Lê o ficheiro da resposta OCSP (output/ocsp_response.der) gerado no C5.3.
 *   2. Calcula o digest (SHA-256) da resposta.
 *   3. Constrói um TimeStampRequest (com nonce e pedido de certificado da TSA).
 *   4. Envia o pedido à TSA por HTTP POST (application/timestamp-query).
 *   5. Valida a resposta e grava o token (output/ocsp_response.tsr).
 *
 * Uso:
 *   java -cp c5-ocsp.jar pt.ipp.estg.lsirc.ca.TimestampClient <urlTSA> [ficheiroEntrada]
 *
 * Exemplo:
 *   java -cp c5-ocsp.jar pt.ipp.estg.lsirc.ca.TimestampClient http://ts.cartaodecidadao.pt/tsa/server
 *
 * LSIRC - Criptografia Aplicada - Grupo 06
 */
public class TimestampClient {

    private static final Path OUT_DIR = Paths.get("output");

    public static void main(String[] args) {
        Security.addProvider(new BouncyCastleProvider());

        try {
            if (args.length < 1) {
                System.out.println("Uso: TimestampClient <urlTSA> [ficheiroEntrada=output/ocsp_response.der]");
                return;
            }
            String tsaUrl = args[0];
            Path input = (args.length >= 2)
                    ? Paths.get(args[1])
                    : OUT_DIR.resolve("ocsp_response.der");

            System.out.println("== C5.4 - Timestamp da resposta OCSP ==");
            System.out.println("Ficheiro a carimbar: " + input.toAbsolutePath());
            System.out.println("TSA                : " + tsaUrl);

            byte[] data = Files.readAllBytes(input);

            // 1. Digest SHA-256 dos dados a carimbar.
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);

            // 2. Construir o pedido de timestamp.
            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            // Pedir que a TSA inclua o seu certificado na resposta (facilita a validação).
            reqGen.setCertReq(true);

            BigInteger nonce = new BigInteger(64, new SecureRandom());
            TimeStampRequest tsReq = reqGen.generate(
                    org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256,
                    digest,
                    nonce);

            // 3. Enviar à TSA.
            byte[] respBytes = sendTsaRequest(tsaUrl, tsReq.getEncoded());

            // 4. Validar a resposta.
            TimeStampResponse tsResp = new TimeStampResponse(respBytes);
            tsResp.validate(tsReq); // verifica nonce, digest e estado

            TimeStampToken token = tsResp.getTimeStampToken();
            if (token == null) {
                System.out.println("A TSA não devolveu token. Estado: " + tsResp.getStatus()
                        + " (" + tsResp.getStatusString() + ")");
                return;
            }

            System.out.println("Timestamp emitido em: " + token.getTimeStampInfo().getGenTime());
            System.out.println("Política da TSA     : " + token.getTimeStampInfo().getPolicy());
            System.out.println("Número de série     : "
                    + token.getTimeStampInfo().getSerialNumber().toString(16).toUpperCase());

            // 5. Gravar o token (.tsr) - parte da entrega.
            Files.createDirectories(OUT_DIR);
            Path out = OUT_DIR.resolve("ocsp_response.tsr");
            Files.write(out, token.getEncoded());
            System.out.println("Token gravado em    : " + out.toAbsolutePath());

        } catch (Exception e) {
            System.err.println("ERRO: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Envia o pedido à TSA por HTTP POST e devolve os bytes da resposta.
     */
    private static byte[] sendTsaRequest(String url, byte[] request) throws Exception {
        HttpURLConnection con = (HttpURLConnection) new URL(url).openConnection();
        con.setRequestMethod("POST");
        con.setDoOutput(true);
        con.setRequestProperty("Content-Type", "application/timestamp-query");
        con.setRequestProperty("Accept", "application/timestamp-reply");
        con.setConnectTimeout(15000);
        con.setReadTimeout(15000);

        try (OutputStream os = con.getOutputStream()) {
            os.write(request);
        }

        int code = con.getResponseCode();
        if (code != HttpURLConnection.HTTP_OK) {
            throw new IllegalStateException("TSA devolveu HTTP " + code);
        }
        try (var in = con.getInputStream()) {
            return in.readAllBytes();
        }
    }
}
