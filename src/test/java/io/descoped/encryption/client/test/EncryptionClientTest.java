package io.descoped.encryption.client.test;

import io.descoped.encryption.client.DecryptionException;
import io.descoped.encryption.client.EncryptionClient;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Argon2id;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EncryptionClientTest {

    // The ciphertext layout, written out here rather than read from the library, so a change to the format fails a
    // test: format byte | key id length | key id | nonce (24) | ciphertext | tag (16).
    private static final byte FORMAT_3 = 3;
    private static final int NONCE_LENGTH = 24;
    private static final int TAG_LENGTH = 16;
    private static final int KEY_LENGTH = 32;
    private static final int MAX_KEY_ID_LENGTH = 64;
    /** The key id the tests encrypt with. */
    static final byte[] ID = "test-key-1".getBytes(StandardCharsets.UTF_8);
    private static final int HEADER_LENGTH = 2 + ID.length + NONCE_LENGTH;
    private static final int OVERHEAD = HEADER_LENGTH + TAG_LENGTH;

    private static final byte[] PAYLOAD = "{\"data\" : \"somevalue\"}".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CONTEXT = "record-42".getBytes(StandardCharsets.UTF_8);
    /** The cheapest Argon2id cost accepted, so the tests stay fast; the default cost is tested once. */
    private static final Argon2id.Parameters CHEAP = new Argon2id.Parameters(Argon2id.Parameters.MIN_MEMORY_KIB, 2, 1);

    private static SecretMemory memory;
    private static EncryptionClient client;

    @BeforeAll
    static void open() {
        memory = SecretMemory.create(Map.of());
        client = new EncryptionClient(memory);
    }

    @AfterAll
    static void close() {
        memory.close();
    }

    @Test
    void roundTripOfASecret() {
        try (Secret key = client.generateKey();
             Secret plaintext = memory.fromBytes(PAYLOAD.clone());
             Secret decrypted = client.decrypt(key, client.encrypt(key, ID, plaintext))) {
            assertTrue(decrypted.contentEquals(plaintext));
        }
    }

    @Test
    void roundTripForEveryLengthAcrossBlocks() {
        try (Secret key = client.generateKey()) {
            for (int length = 0; length <= 100; length++) {
                byte[] plaintext = new byte[length];
                Arrays.fill(plaintext, (byte) length);

                byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(plaintext));

                assertEquals(length + OVERHEAD, ciphertext.length);
                try (Secret decrypted = client.decrypt(key, ciphertext)) {
                    assertArrayEquals(plaintext, bytes(decrypted), "length " + length);
                }
            }
        }
    }

    @Test
    void aSecretAndAHeapSegmentEncryptTheSamePlaintext() {
        try (Secret key = client.generateKey();
             Secret plaintext = memory.fromBytes(PAYLOAD.clone())) {
            byte[] fromSecret = client.encrypt(key, ID, plaintext, CONTEXT);
            byte[] fromHeap = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD), CONTEXT);
            try (Secret a = client.decrypt(key, fromSecret, CONTEXT);
                 Secret b = client.decrypt(key, fromHeap, CONTEXT)) {
                assertTrue(a.contentEquals(b));
                assertArrayEquals(PAYLOAD, bytes(a));
            }
        }
    }

    @Test
    void theCallersPlaintextIsNotChanged() {
        byte[] plaintext = PAYLOAD.clone();
        try (Secret key = client.generateKey()) {
            client.encrypt(key, ID, MemorySegment.ofArray(plaintext), CONTEXT);
        }
        assertArrayEquals(PAYLOAD, plaintext);
    }

    @Test
    void formatThreeLayout() {
        try (Secret key = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));

            assertEquals(FORMAT_3, ciphertext[0]);
            assertEquals(ID.length, ciphertext[1]);
            assertArrayEquals(ID, Arrays.copyOfRange(ciphertext, 2, 2 + ID.length));
            assertEquals(HEADER_LENGTH + PAYLOAD.length + TAG_LENGTH, ciphertext.length);
            assertEquals(PAYLOAD.length, EncryptionClient.plaintextLength(ciphertext));
        }
    }

    @Test
    void theKeyIdNamesTheKey() {
        try (Secret key = client.generateKey()) {
            assertArrayEquals(ID, EncryptionClient.keyId(client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD))));
            byte[] noId = client.encrypt(key, new byte[0], MemorySegment.ofArray(PAYLOAD));
            assertArrayEquals(new byte[0], EncryptionClient.keyId(noId));
            assertEquals(OVERHEAD - ID.length + PAYLOAD.length, noId.length);
            try (Secret decrypted = client.decrypt(key, noId)) {
                assertArrayEquals(PAYLOAD, bytes(decrypted));
            }
            byte[] longest = new byte[MAX_KEY_ID_LENGTH];
            Arrays.fill(longest, (byte) 'k');
            byte[] ciphertext = client.encrypt(key, longest, MemorySegment.ofArray(PAYLOAD));
            assertArrayEquals(longest, EncryptionClient.keyId(ciphertext));
            try (Secret decrypted = client.decrypt(key, ciphertext)) {
                assertArrayEquals(PAYLOAD, bytes(decrypted));
            }
        }
    }

    @Test
    void aKeyIdThatIsTooLongIsRefused() {
        try (Secret key = client.generateKey()) {
            byte[] tooLong = new byte[MAX_KEY_ID_LENGTH + 1];
            assertThrows(IllegalArgumentException.class,
                    () -> client.encrypt(key, tooLong, MemorySegment.ofArray(PAYLOAD)));
            assertThrows(NullPointerException.class, () -> client.encrypt(key, null, MemorySegment.ofArray(PAYLOAD)));

            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));
            ciphertext[1] = (byte) (MAX_KEY_ID_LENGTH + 1);
            DecryptionException e = assertThrows(DecryptionException.class, () -> EncryptionClient.keyId(ciphertext));
            assertEquals("Key id is longer than 64 bytes: 65", e.getMessage());
            ciphertext[1] = (byte) 0xff;
            assertThrows(DecryptionException.class, () -> client.decrypt(key, ciphertext));
        }
    }

    @Test
    void theCallersKeyIdIsNotChanged() {
        byte[] id = ID.clone();
        try (Secret key = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, id, MemorySegment.ofArray(PAYLOAD));
            EncryptionClient.keyId(ciphertext)[0] ^= 1;
            assertArrayEquals(ID, EncryptionClient.keyId(ciphertext), "keyId returns a copy");
        }
        assertArrayEquals(ID, id);
    }

    @Test
    void everyEncryptionUsesAFreshNonce() {
        try (Secret key = client.generateKey()) {
            Set<String> nonces = new HashSet<>();
            for (int i = 0; i < 1000; i++) {
                byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));
                int nonceAt = HEADER_LENGTH - NONCE_LENGTH;
                nonces.add(Arrays.toString(Arrays.copyOfRange(ciphertext, nonceAt, HEADER_LENGTH)));
            }
            assertEquals(1000, nonces.size());
        }
    }

    @Test
    void associatedDataRoundTrip() {
        try (Secret key = client.generateKey();
             Secret decrypted = client.decrypt(key, client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD), CONTEXT),
                     CONTEXT)) {
            assertArrayEquals(PAYLOAD, bytes(decrypted));
        }
    }

    @Test
    void wrongOrMissingAssociatedDataFails() {
        try (Secret key = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD), CONTEXT);

            assertThrows(DecryptionException.class,
                    () -> client.decrypt(key, ciphertext, "record-43".getBytes(StandardCharsets.UTF_8)));
            assertThrows(DecryptionException.class, () -> client.decrypt(key, ciphertext));
            byte[] withoutContext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));
            assertThrows(DecryptionException.class, () -> client.decrypt(key, withoutContext, CONTEXT));
        }
    }

    @Test
    void changingAnyByteFails() {
        try (Secret key = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD), CONTEXT);
            for (int i = 0; i < ciphertext.length; i++) {
                byte[] changed = ciphertext.clone();
                changed[i] ^= 0x01;
                assertThrows(DecryptionException.class, () -> client.decrypt(key, changed, CONTEXT), "byte " + i);
            }
        }
    }

    @Test
    void truncatedOrUnknownCiphertextFails() {
        try (Secret key = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));

            assertThrows(DecryptionException.class, () -> client.decrypt(key, new byte[0]));
            assertThrows(DecryptionException.class, () -> client.decrypt(key, Arrays.copyOf(ciphertext, 1)));
            assertThrows(DecryptionException.class, () -> client.decrypt(key, Arrays.copyOf(ciphertext, OVERHEAD - 1)));
            assertThrows(DecryptionException.class,
                    () -> client.decrypt(key, Arrays.copyOf(ciphertext, ciphertext.length - 1)));
            for (byte format : new byte[]{0, 1, 2, 4, -1}) {
                byte[] unknown = ciphertext.clone();
                unknown[0] = format;
                DecryptionException e = assertThrows(DecryptionException.class, () -> client.decrypt(key, unknown));
                assertEquals("Unsupported ciphertext format: " + format, e.getMessage());
            }
        }
    }

    @Test
    void anEmptyPlaintextIsAuthenticatedToo() {
        try (Secret key = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(new byte[0]), CONTEXT);

            assertEquals(OVERHEAD, ciphertext.length);
            try (Secret decrypted = client.decrypt(key, ciphertext, CONTEXT)) {
                assertEquals(0, decrypted.length());
            }
            ciphertext[ciphertext.length - 1] ^= 1;
            assertThrows(DecryptionException.class, () -> client.decrypt(key, ciphertext, CONTEXT));
        }
    }

    @Test
    void wrongKeyFails() {
        try (Secret key = client.generateKey();
             Secret other = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));

            DecryptionException e = assertThrows(DecryptionException.class, () -> client.decrypt(other, ciphertext));
            assertTrue(e.getMessage().startsWith("Authentication failed"), e.getMessage());
        }
    }

    @Test
    void aKeyOfAnotherSizeIsRejected() {
        try (Secret key128 = memory.fromBytes(new byte[16]);
             Secret key = client.generateKey()) {
            assertThrows(IllegalArgumentException.class,
                    () -> client.encrypt(key128, ID, MemorySegment.ofArray(PAYLOAD)));
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));
            assertThrows(IllegalArgumentException.class, () -> client.decrypt(key128, ciphertext));
            assertThrows(NullPointerException.class, () -> client.encrypt(null, ID, MemorySegment.ofArray(PAYLOAD)));
            assertThrows(NullPointerException.class, () -> client.encrypt(key, ID, (MemorySegment) null));
            assertThrows(NullPointerException.class, () -> client.encrypt(key, ID, (Secret) null));
            assertThrows(NullPointerException.class, () -> client.decrypt(key, null));
            assertThrows(NullPointerException.class, () -> new EncryptionClient(null));
        }
    }

    @Test
    void generatedAndImportedKeys() {
        try (Secret key = client.generateKey();
             Secret other = client.generateKey()) {
            assertEquals(KEY_LENGTH, key.length());
            assertFalse(key.contentEquals(other));

            byte[] raw = bytes(key);
            try (Secret imported = memory.fromBytes(raw);
                 Secret decrypted = client.decrypt(imported, client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD)))) {
                assertArrayEquals(new byte[KEY_LENGTH], raw, "fromBytes wipes the caller's copy");
                assertArrayEquals(PAYLOAD, bytes(decrypted));
            }
        }
    }

    @Test
    void argon2idKeys() {
        Argon2.assumeAvailable();
        byte[] salt = client.generateSalt();
        try (Secret password = memory.fromChars("SECURE_KMS_TOKEN".toCharArray());
             Secret key1 = client.deriveKey(password, salt, CHEAP);
             Secret key2 = client.deriveKey(password, salt, CHEAP);
             Secret otherSalt = client.deriveKey(password, client.generateSalt(), CHEAP);
             Secret otherCost = client.deriveKey(password, salt, new Argon2id.Parameters(CHEAP.memoryKiB(), 3, 1));
             Secret decrypted = client.decrypt(key2, client.encrypt(key1, ID, MemorySegment.ofArray(PAYLOAD)))) {
            assertEquals(KEY_LENGTH, key1.length());
            assertTrue(key1.contentEquals(key2));
            assertFalse(key1.contentEquals(otherSalt));
            assertFalse(key1.contentEquals(otherCost));
            assertArrayEquals(PAYLOAD, bytes(decrypted));
        }
    }

    @Test
    void theDefaultKeyDerivationIsArgon2idAtRfc9106sRecommendedCost() {
        Argon2.assumeAvailable();
        assertEquals(new Argon2id.Parameters(65_536, 3, 4), EncryptionClient.ARGON2ID_PARAMETERS);
        byte[] salt = client.generateSalt();
        try (Secret password = memory.fromChars("SECURE_KMS_TOKEN".toCharArray());
             Secret byDefault = client.deriveKey(password, salt);
             Secret explicit = client.deriveKey(password, salt, EncryptionClient.ARGON2ID_PARAMETERS);
             Secret pbkdf2 = client.deriveKeyWithPbkdf2(password, salt)) {
            assertTrue(byDefault.contentEquals(explicit));
            assertFalse(byDefault.contentEquals(pbkdf2));
        }
    }

    @Test
    void pbkdf2Keys() {
        byte[] salt = client.generateSalt();
        try (Secret password = memory.fromChars("SECURE_KMS_TOKEN".toCharArray());
             Secret key1 = client.deriveKeyWithPbkdf2(password, salt);
             Secret key2 = client.deriveKeyWithPbkdf2(password, salt, EncryptionClient.PBKDF2_ITERATIONS);
             Secret more = client.deriveKeyWithPbkdf2(password, salt, EncryptionClient.PBKDF2_ITERATIONS + 1)) {
            assertEquals(KEY_LENGTH, key1.length());
            assertTrue(key1.contentEquals(key2));
            assertFalse(key1.contentEquals(more));
        }
    }

    @Test
    void weakKeyDerivationInputIsRejected() {
        byte[] salt = client.generateSalt();
        try (Secret password = memory.fromChars("SECURE_KMS_TOKEN".toCharArray());
             Secret empty = memory.fromBytes(new byte[0])) {
            assertThrows(IllegalArgumentException.class, () -> client.deriveKey(empty, salt, CHEAP));
            assertThrows(IllegalArgumentException.class, () -> client.deriveKey(password, new byte[15], CHEAP));
            assertThrows(IllegalArgumentException.class, () -> client.deriveKeyWithPbkdf2(empty, salt));
            assertThrows(IllegalArgumentException.class, () -> client.deriveKeyWithPbkdf2(password, new byte[15]));
            assertThrows(IllegalArgumentException.class,
                    () -> client.deriveKeyWithPbkdf2(password, salt, EncryptionClient.PBKDF2_ITERATIONS - 1));
            assertThrows(IllegalArgumentException.class,
                    () -> new Argon2id.Parameters(Argon2id.Parameters.MIN_MEMORY_KIB - 1, 2, 1));
            assertThrows(NullPointerException.class, () -> client.deriveKey(null, salt));
            assertThrows(NullPointerException.class, () -> client.deriveKey(password, null));
            assertThrows(NullPointerException.class, () -> client.deriveKey(password, salt, null));
            assertThrows(NullPointerException.class, () -> client.deriveKeyWithPbkdf2(null, salt));
        }
    }

    @Test
    void salts() {
        assertEquals(EncryptionClient.SALT_LENGTH, client.generateSalt().length);
        assertFalse(Arrays.equals(client.generateSalt(), client.generateSalt()));
    }

    @Test
    void oneClientAndKeyFromManyThreads() throws Exception {
        try (Secret key = client.generateKey();
             ExecutorService executor = Executors.newFixedThreadPool(8)) {
            List<Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < 64; i++) {
                byte[] plaintext = ("message " + i).getBytes(StandardCharsets.UTF_8);
                results.add(executor.submit(() -> {
                    for (int j = 0; j < 50; j++) {
                        try (Secret decrypted = client.decrypt(key, client.encrypt(key, ID,
                                MemorySegment.ofArray(plaintext)))) {
                            if (!Arrays.equals(plaintext, bytes(decrypted))) {
                                return false;
                            }
                        }
                    }
                    return true;
                }));
            }
            for (Future<Boolean> result : results) {
                assertTrue(result.get());
            }
        }
    }

    /** A heap copy of a secret, for comparing in a test; never done in the library. */
    static byte[] bytes(Secret secret) {
        return secret.withSegment(segment -> segment.toArray(ValueLayout.JAVA_BYTE));
    }
}
