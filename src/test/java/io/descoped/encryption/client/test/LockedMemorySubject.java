package io.descoped.encryption.client.test;

import io.descoped.encryption.client.EncryptionClient;
import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;

import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.Random;

/**
 * The subject {@link LockedMemoryLimitTest} runs in a child JVM under a low locked-memory limit: with
 * {@code safe.memory.lock=required}, a 64 MiB plaintext decrypts with {@code decryptInto}, which uses no locked
 * memory, while {@code decrypt}, whose plaintext is a {@link Secret} in locked memory, is refused.
 */
public final class LockedMemorySubject {

    private static final byte[] KEY_ID = "canary-key".getBytes(StandardCharsets.UTF_8);

    /** The plaintext's size: far beyond the limit the test sets. */
    static final int LENGTH = 64 << 20;

    private LockedMemorySubject() {
    }

    /**
     * Encrypts and decrypts a 64 MiB plaintext both ways, and prints what happened.
     *
     * @param args none
     */
    public static void main(String[] args) {
        try (SecretMemory memory = SecretMemory.create(Map.of(SecretMemory.LOCK_KEY, "required"))) {
            EncryptionClient client = new EncryptionClient(memory);
            try (Secret key = client.generateKey()) {
                run(client, key);
            }
        }
    }

    private static void run(EncryptionClient client, Secret key) {
        byte[] plaintext = new byte[LENGTH];
        new Random(42).nextBytes(plaintext);
        byte[] ciphertext = client.encrypt(key, KEY_ID, MemorySegment.ofArray(plaintext));

        byte[] out = new byte[EncryptionClient.plaintextLength(ciphertext)];
        client.decryptInto(key, ciphertext, MemorySegment.ofArray(out));
        System.out.println("DECRYPT INTO " + Arrays.equals(plaintext, out));

        try (Secret _ = client.decrypt(key, ciphertext)) {
            System.out.println("DECRYPT REFUSED false");
        } catch (SafeBuffersException e) {
            System.out.println("DECRYPT REFUSED true");
        }
    }
}
