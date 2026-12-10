import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

public class Aes256GcmExample {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int KEY_SIZE_BITS = 256;
    private static final int NONCE_LENGTH_BYTES = 12; // 96 bits (recommended standard)
    private static final int TAG_LENGTH_BITS = 128;   // 16-byte authentication tag

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static void main(String[] args) throws Exception {
        // 1. Generate a 256-bit AES key
        SecretKey key = generateKey();

        String plaintext = "Top secret message";
        byte[] aad = "user_id:12345".getBytes(StandardCharsets.UTF_8);

        // 2. Encrypt -> returns [12-byte Nonce][Ciphertext + 16-byte Auth Tag]
        byte[] encryptedPayload = encrypt(plaintext.getBytes(StandardCharsets.UTF_8), key, aad);

        // 3. Decrypt & verify authenticity
        byte[] decryptedBytes = decrypt(encryptedPayload, key, aad);
        String decryptedText = new String(decryptedBytes, StandardCharsets.UTF_8);

        System.out.println("Decrypted: " + decryptedText);
    }

    public static SecretKey generateKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(KEY_SIZE_BITS, SECURE_RANDOM);
        return keyGen.generateKey();
    }

    public static byte[] encrypt(byte[] plaintext, SecretKey key, byte[] aad) throws Exception {
        byte[] nonce = new byte[NONCE_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(nonce);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BITS, nonce);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);

        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }

        byte[] ciphertextWithTag = cipher.doFinal(plaintext);

        // Pack nonce + ciphertext + tag into a single byte array for storage/transmission
        return ByteBuffer.allocate(nonce.length + ciphertextWithTag.length)
                .put(nonce)
                .put(ciphertextWithTag)
                .array();
    }

    public static byte[] decrypt(byte[] payload, SecretKey key, byte[] aad) throws Exception {
        if (payload.length < NONCE_LENGTH_BYTES + (TAG_LENGTH_BITS / 8)) {
            throw new IllegalArgumentException("Invalid payload length");
        }

        ByteBuffer buffer = ByteBuffer.wrap(payload);

        byte[] nonce = new byte[NONCE_LENGTH_BYTES];
        buffer.get(nonce);

        byte[] ciphertextWithTag = new byte[buffer.remaining()];
        buffer.get(ciphertextWithTag);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BITS, nonce);
        cipher.init(Cipher.DECRYPT_MODE, key, spec);

        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }

        // Throws AEADBadTagException if ciphertext, nonce, key, or AAD was tampered with
        return cipher.doFinal(ciphertextWithTag);
    }
}