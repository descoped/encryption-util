package io.descoped.encryption.client.test;

import io.descoped.encryption.client.DecryptionException;
import io.descoped.encryption.client.EncryptionClient;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** {@code decryptInto} and {@code plaintextLength}: plaintext that is not secret, into the caller's memory. */
class DecryptIntoTest {

    private static final byte[] ID = EncryptionClientTest.ID;
    /** Format byte, key id length, the key id, nonce (24) and tag (16). */
    private static final int OVERHEAD = 2 + ID.length + 24 + 16;
    private static final byte[] PAYLOAD = "{\"document\" : \"collected data\"}".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CONTEXT = "record-42".getBytes(StandardCharsets.UTF_8);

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
    void intoAHeapSegment() {
        try (Secret key = client.generateKey()) {
            for (int length : new int[]{0, 1, 15, 16, 17, 1000, 65_537}) {
                byte[] plaintext = new byte[length];
                Arrays.fill(plaintext, (byte) length);
                byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(plaintext), CONTEXT);

                assertEquals(length, EncryptionClient.plaintextLength(ciphertext));
                byte[] out = new byte[EncryptionClient.plaintextLength(ciphertext)];
                assertEquals(length, client.decryptInto(key, ciphertext, CONTEXT, MemorySegment.ofArray(out)));
                assertArrayEquals(plaintext, out, "length " + length);
            }
        }
    }

    @Test
    void intoANativeSegment() {
        try (Secret key = client.generateKey();
             Arena arena = Arena.ofConfined()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));
            MemorySegment out = arena.allocate(EncryptionClient.plaintextLength(ciphertext));

            assertEquals(PAYLOAD.length, client.decryptInto(key, ciphertext, out));
            assertArrayEquals(PAYLOAD, out.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void theSamePlaintextAsDecrypt() {
        try (Secret key = client.generateKey();
             Secret plaintext = memory.fromBytes(PAYLOAD.clone())) {
            byte[] ciphertext = client.encrypt(key, ID, plaintext, CONTEXT);
            byte[] out = new byte[PAYLOAD.length];
            client.decryptInto(key, ciphertext, CONTEXT, MemorySegment.ofArray(out));
            try (Secret decrypted = client.decrypt(key, ciphertext, CONTEXT)) {
                assertArrayEquals(EncryptionClientTest.bytes(decrypted), out);
            }
        }
    }

    @Test
    void onlyThePlaintextsBytesOfALargerSegmentAreWritten() {
        try (Secret key = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));
            byte[] out = new byte[PAYLOAD.length + 10];
            Arrays.fill(out, (byte) 0x55);

            assertEquals(PAYLOAD.length, client.decryptInto(key, ciphertext, MemorySegment.ofArray(out)));
            assertArrayEquals(PAYLOAD, Arrays.copyOf(out, PAYLOAD.length));
            byte[] rest = new byte[10];
            Arrays.fill(rest, (byte) 0x55);
            assertArrayEquals(rest, Arrays.copyOfRange(out, PAYLOAD.length, out.length));
        }
    }

    @Test
    void aChangedByteLeavesNothingInTheDestination() {
        try (Secret key = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD), CONTEXT);
            for (int i = 0; i < ciphertext.length; i++) {
                byte[] changed = ciphertext.clone();
                changed[i] ^= 0x01;
                int at = i;
                assertNothingLeft(out -> client.decryptInto(key, changed, CONTEXT, out), "byte " + at);
            }
        }
    }

    @Test
    void aWrongKeyOrAssociatedDataLeavesNothingInTheDestination() {
        try (Secret key = client.generateKey();
             Secret other = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD), CONTEXT);

            assertNothingLeft(out -> client.decryptInto(other, ciphertext, CONTEXT, out), "wrong key");
            assertNothingLeft(out -> client.decryptInto(key, ciphertext,
                    "record-43".getBytes(StandardCharsets.UTF_8), out), "wrong associated data");
            assertNothingLeft(out -> client.decryptInto(key, ciphertext, out), "no associated data");
        }
    }

    @Test
    void aShortOrForeignCiphertextIsRefusedBeforeAnythingIsWritten() {
        try (Secret key = client.generateKey()) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));
            byte[] foreign = ciphertext.clone();
            foreign[0] = 2;
            for (byte[] bad : new byte[][]{new byte[0], Arrays.copyOf(ciphertext, OVERHEAD - 1), foreign}) {
                assertThrows(DecryptionException.class, () -> EncryptionClient.plaintextLength(bad));
                byte[] out = new byte[PAYLOAD.length];
                Arrays.fill(out, (byte) 0x55);
                assertThrows(DecryptionException.class, () -> client.decryptInto(key, bad, MemorySegment.ofArray(out)));
                byte[] untouched = new byte[PAYLOAD.length];
                Arrays.fill(untouched, (byte) 0x55);
                assertArrayEquals(untouched, out);
            }
            DecryptionException e = assertThrows(DecryptionException.class,
                    () -> EncryptionClient.plaintextLength(foreign));
            assertEquals("Unsupported ciphertext format: 2", e.getMessage());
            assertEquals(0, EncryptionClient.plaintextLength(Arrays.copyOf(ciphertext, OVERHEAD)));
        }
    }

    @Test
    void aDestinationThatIsTooSmallReadOnlyOrOverlappingIsRefused() {
        try (Secret key = client.generateKey();
             Secret key128 = memory.fromBytes(new byte[16])) {
            byte[] ciphertext = client.encrypt(key, ID, MemorySegment.ofArray(PAYLOAD));
            byte[] small = new byte[PAYLOAD.length - 1];

            assertThrows(IllegalArgumentException.class,
                    () -> client.decryptInto(key, ciphertext, MemorySegment.ofArray(small)));
            assertArrayEquals(new byte[small.length], small);
            assertThrows(IllegalArgumentException.class, () -> client.decryptInto(key, ciphertext,
                    MemorySegment.ofArray(new byte[PAYLOAD.length]).asReadOnly()));
            assertThrows(IllegalArgumentException.class,
                    () -> client.decryptInto(key128, ciphertext, MemorySegment.ofArray(new byte[PAYLOAD.length])));
            byte[] copy = ciphertext.clone();
            assertThrows(IllegalArgumentException.class,
                    () -> client.decryptInto(key, copy, MemorySegment.ofArray(copy)), "decrypting over the ciphertext");
            assertArrayEquals(ciphertext, copy);
            byte[] aad = new byte[PAYLOAD.length];
            assertThrows(IllegalArgumentException.class,
                    () -> client.decryptInto(key, ciphertext, aad, MemorySegment.ofArray(aad)),
                    "decrypting over the associated data");
            assertThrows(NullPointerException.class, () -> client.decryptInto(key, ciphertext, null));
            assertThrows(NullPointerException.class,
                    () -> client.decryptInto(key, null, MemorySegment.ofArray(new byte[1])));
            assertThrows(NullPointerException.class,
                    () -> client.decryptInto(null, ciphertext, MemorySegment.ofArray(new byte[PAYLOAD.length])));
            assertThrows(NullPointerException.class, () -> client.decryptInto(key, ciphertext, null,
                    MemorySegment.ofArray(new byte[PAYLOAD.length])));
            assertThrows(NullPointerException.class, () -> EncryptionClient.plaintextLength(null));
            assertThrows(NullPointerException.class, () -> client.decryptInto(key, new byte[0], null),
                    "null before a malformed ciphertext");
            assertThrows(NullPointerException.class, () -> client.decrypt(key, new byte[0], null),
                    "null before a malformed ciphertext");
        }
    }

    /** The decryption fails, and leaves the destination all zeros: heap and native, prefilled with zeros. */
    private static void assertNothingLeft(Function<MemorySegment, Integer> decrypt, String what) {
        byte[] heap = new byte[PAYLOAD.length];
        assertThrows(DecryptionException.class, () -> decrypt.apply(MemorySegment.ofArray(heap)), what);
        assertArrayEquals(new byte[PAYLOAD.length], heap, what);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(PAYLOAD.length);
            assertThrows(DecryptionException.class, () -> decrypt.apply(out), what);
            assertArrayEquals(new byte[PAYLOAD.length], out.toArray(ValueLayout.JAVA_BYTE), what);
        }
    }
}
