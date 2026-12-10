import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class Main {

    public static void main(String[] args) throws Exception {
        // 1. Generate a 256-bit key and define a short test message + associated data
        SecretKey key = Aes256GcmExample.generateKey();
        String originalText = "Encrypt this text";
        byte[] aad = "session:demo-1".getBytes(StandardCharsets.UTF_8);

        // 2. Encrypt the message
        byte[] encryptedPayload = Aes256GcmExample.encrypt(
                originalText.getBytes(StandardCharsets.UTF_8),
                key,
                aad
        );

        String encodedPayload = Base64.getEncoder().encodeToString(encryptedPayload);
        System.out.println("Original : " + originalText);
        System.out.println("Encrypted: " + encodedPayload);

        // 3. Decrypt it back to plain text
        byte[] decodedPayload = Base64.getDecoder().decode(encodedPayload);
        byte[] decryptedBytes = Aes256GcmExample.decrypt(decodedPayload, key, aad);
        String decryptedText = new String(decryptedBytes, StandardCharsets.UTF_8);

        System.out.println("Decrypted: " + decryptedText);
    }
}