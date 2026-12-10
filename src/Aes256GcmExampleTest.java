import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class Aes256GcmExampleTest {

    private SecretKey key;
    private byte[] aad;

    @BeforeEach
    void setUp() throws Exception {
        key = Aes256GcmExample.generateKey();
        aad = "user_id:12345".getBytes(StandardCharsets.UTF_8);
    }

    // 1. Happy path: encrypts and decrypts back to original plaintext
    @Test
    void encryptAndDecrypt_roundTripSucceeds() throws Exception {
        byte[] plaintext = "Top secret message".getBytes(StandardCharsets.UTF_8);

        byte[] payload = Aes256GcmExample.encrypt(plaintext, key, aad);
        byte[] decrypted = Aes256GcmExample.decrypt(payload, key, aad);

        assertArrayEquals(plaintext, decrypted);
    }

    // 2. Nonce uniqueness: encrypting the same plaintext twice produces different payloads
    @Test
    void encrypt_samePlaintextTwice_producesDistinctPayloads() throws Exception {
        byte[] plaintext = "Repeat message".getBytes(StandardCharsets.UTF_8);

        byte[] firstPayload = Aes256GcmExample.encrypt(plaintext, key, aad);
        byte[] secondPayload = Aes256GcmExample.encrypt(plaintext, key, aad);

        assertNotEquals(Arrays.hashCode(firstPayload), Arrays.hashCode(secondPayload));
        assertFalse(Arrays.equals(firstPayload, secondPayload));
    }

    // 3. Ciphertext tampering: flipping a bit in the payload causes AEADBadTagException
    @Test
    void decrypt_tamperedCiphertext_throwsAEADBadTagException() throws Exception {
        byte[] plaintext = "Sensitive data".getBytes(StandardCharsets.UTF_8);
        byte[] payload = Aes256GcmExample.encrypt(plaintext, key, aad);

        // Flip a bit near the end of the payload (ciphertext or auth tag)
        payload[payload.length - 1] ^= 0x01;

        assertThrows(AEADBadTagException.class,
                () -> Aes256GcmExample.decrypt(payload, key, aad));
    }

    // 4. Associated Data mismatch: changing AAD breaks authentication
    @Test
    void decrypt_mismatchedAad_throwsAEADBadTagException() throws Exception {
        byte[] plaintext = "Bound to user_id:12345".getBytes(StandardCharsets.UTF_8);
        byte[] payload = Aes256GcmExample.encrypt(plaintext, key, aad);

        byte[] wrongAad = "user_id:99999".getBytes(StandardCharsets.UTF_8);

        assertThrows(AEADBadTagException.class,
                () -> Aes256GcmExample.decrypt(payload, key, wrongAad));
    }

    // 5. Wrong key: decrypting with a different 256-bit key fails authentication
    @Test
    void decrypt_wrongKey_throwsAEADBadTagException() throws Exception {
        byte[] plaintext = "Key-protected payload".getBytes(StandardCharsets.UTF_8);
        byte[] payload = Aes256GcmExample.encrypt(plaintext, key, aad);

        SecretKey differentKey = Aes256GcmExample.generateKey();

        assertThrows(AEADBadTagException.class,
                () -> Aes256GcmExample.decrypt(payload, differentKey, aad));
    }
}