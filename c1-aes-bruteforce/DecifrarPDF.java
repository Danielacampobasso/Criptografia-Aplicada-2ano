import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.MessageDigest;

public class DecifrarPDF {

    public static void main(String[] args) throws Exception {

        String ficheiroEncriptado = "Encrypted_G06_pdf.enc";
        String ficheiroSaida = "Encrypted_G06_pdf.pdf";

        if (args.length == 2) {
            ficheiroEncriptado = args[0];
            ficheiroSaida = args[1];
        }

        byte[] dadosEncriptados = lerFicheiro(ficheiroEncriptado);
        System.out.println("Ficheiro lido: " + dadosEncriptados.length + " bytes");

        System.out.println("A tentar brute-force...");
        long inicio = System.currentTimeMillis();

        int numeroEncontrado = -1;
        byte[] pdfDecifrado = null;

        for (int numero = 1000000; numero <= 9999999; numero++) {

            String hashCompleto = hashPassword(Integer.toString(numero));
            String chave16 = hashCompleto.substring(0, 16);

            byte[] resultado = tentarDecifrar("AES/ECB/PKCS5Padding", chave16, dadosEncriptados);

            if (resultado != null && validPDF(resultado)) {
                numeroEncontrado = numero;
                pdfDecifrado = resultado;
                long fim = System.currentTimeMillis();
                System.out.println("Numero encontrado: " + numero);
                System.out.println("Hash SHA-1: " + hashCompleto);
                System.out.println("Chave usada: " + chave16);
                System.out.println("Tempo: " + (fim - inicio) / 1000 + "s");
                break;
            }

            if (numero % 500000 == 0) {
                System.out.println("Progresso: " + numero);
            }
        }

        if (pdfDecifrado != null) {
            guardarFicheiro(ficheiroSaida, pdfDecifrado);
            System.out.println("PDF guardado: " + ficheiroSaida);
        } else {
            System.out.println("Nao foi encontrado nenhum numero valido.");
        }
    }

    private static String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] hash = md.digest(password.getBytes());
        StringBuilder hexString = new StringBuilder();
        for (byte b : hash) {
            hexString.append(String.format("%02x", b));
        }
        return hexString.toString();
    }

    private static boolean validPDF(byte[] data) {
        if (data.length < 10)
            return false;
        return new String(data, 0, 4).equals("%PDF");
    }

    private static byte[] tentarDecifrar(String algoritmo, String chave16, byte[] dadosCifrados) {
        try {
            SecretKeySpec keySpec = new SecretKeySpec(chave16.getBytes("ASCII"), "AES");
            Cipher cipher = Cipher.getInstance(algoritmo);
            cipher.init(Cipher.DECRYPT_MODE, keySpec);
            return cipher.doFinal(dadosCifrados);
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] lerFicheiro(String caminho) throws Exception {
        FileInputStream fis = new FileInputStream(caminho);
        byte[] dados = fis.readAllBytes();
        fis.close();
        return dados;
    }

    private static void guardarFicheiro(String caminho, byte[] dados) throws Exception {
        FileOutputStream fos = new FileOutputStream(caminho);
        fos.write(dados);
        fos.close();
    }
}
