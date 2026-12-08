package consumer;

import io.descoped.encryption.client.DecryptionException;
import io.descoped.encryption.client.EncryptionClient;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;

import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

/**
 * Uses the library as an application would: random key, derived key, associated data, tamper detection.
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) {
        String mode = args.length > 0 ? args[0] : "?";
        byte[] context = "record-1".getBytes(StandardCharsets.UTF_8);
        try (SecretMemory memory = SecretMemory.create(Map.of());
             Secret plaintext = memory.fromChars("smoke test".toCharArray());
             Secret password = memory.fromChars("password".toCharArray())) {
            EncryptionClient client = new EncryptionClient(memory);

            byte[] keyId = "k1".getBytes(StandardCharsets.UTF_8);
            try (Secret random = client.generateKey()) {
                byte[] ciphertext = client.encrypt(random, keyId, plaintext, context);
                check(Arrays.equals(keyId, EncryptionClient.keyId(ciphertext)), "key id in the ciphertext");
                try (Secret decrypted = client.decrypt(random, ciphertext, context)) {
                    check(decrypted.contentEquals(plaintext), "random key round trip");
                }
            }

            try (Secret derived = client.deriveKeyWithPbkdf2(password, client.generateSalt())) {
                byte[] ciphertext = client.encrypt(derived, new byte[0], MemorySegment.ofArray(new byte[]{1, 2, 3}));
                try (Secret decrypted = client.decrypt(derived, ciphertext)) {
                    check(decrypted.length() == 3, "derived key round trip");
                }
                ciphertext[ciphertext.length - 1] ^= 1;
                try (Secret _ = client.decrypt(derived, ciphertext)) {
                    check(false, "tampered ciphertext rejected");
                } catch (DecryptionException expected) {
                    // rejected, as it must be
                }
            }
        }

        Module module = EncryptionClient.class.getModule();
        System.out.println("OK (" + mode + "): " + (module.isNamed() ? "module " + module.getName() : "class path"));
    }

    private static void check(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }
}
