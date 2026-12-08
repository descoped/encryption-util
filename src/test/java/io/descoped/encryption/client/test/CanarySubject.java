package io.descoped.encryption.client.test;

import io.descoped.encryption.client.EncryptionClient;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.test.support.HeapDump;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;

/**
 * The subject {@link HeapCanaryTest} runs in a child JVM: {@code <canary file> <dump file> <mode>}. It reads the canary
 * into guarded memory and hands it only to {@link EncryptionClient}, as the plaintext, the key or the password (the
 * plaintext decrypted into native memory by {@code decryptInto} is compared there and wiped), then
 * dumps the heap. It prints {@code ROUND TRIP true} when the operation gave the right result.
 */
public final class CanarySubject {

    private static final byte[] KEY_ID = "canary-key".getBytes(StandardCharsets.UTF_8);

    private static final byte[] CONTEXT = "record-42".getBytes(StandardCharsets.UTF_8);

    private CanarySubject() {
    }

    /**
     * Runs one mode.
     *
     * @param args the canary file, the dump file and the mode: {@code plaintext}, {@code key}, {@code argon2id},
     *             {@code pbkdf2}, {@code decrypt-into-key} or {@code decrypt-into-native}
     * @throws IOException if the canary cannot be read or the heap cannot be dumped
     */
    public static void main(String[] args) throws IOException {
        Path file = Path.of(args[0]);
        Path dump = Path.of(args[1]);
        String mode = args[2];
        try (SecretMemory memory = SecretMemory.create(Map.of());
             Secret canary = readGuarded(memory, file)) {
            canary.withSegment(segment -> {
                HeapDump.checksum(segment);
                return null;
            });
            EncryptionClient client = new EncryptionClient(memory);
            boolean ok = switch (mode) {
                // The canary encrypted and decrypted again, with a random key.
                case "plaintext" -> {
                    try (Secret key = client.generateKey()) {
                        yield roundTrip(client, key, canary);
                    }
                }
                // The first 32 bytes of the canary as the key.
                case "key" -> {
                    try (Secret key = memory.allocate(EncryptionClient.KEY_LENGTH, out -> canary.withSegment(s -> {
                        MemorySegment.copy(s, 0, out, 0, EncryptionClient.KEY_LENGTH);
                        return null;
                    }));
                         Secret plaintext = client.generateKey()) {
                        yield roundTrip(client, key, plaintext);
                    }
                }
                // The canary as the password; the derived key then encrypts and decrypts.
                case "argon2id" -> {
                    try (Secret key = client.deriveKey(canary, client.generateSalt());
                         Secret plaintext = client.generateKey()) {
                        yield roundTrip(client, key, plaintext);
                    }
                }
                case "pbkdf2" -> {
                    try (Secret key = client.deriveKeyWithPbkdf2(canary, client.generateSalt());
                         Secret plaintext = client.generateKey()) {
                        yield roundTrip(client, key, plaintext);
                    }
                }
                // The first 32 bytes of the canary as the key of decryptInto, into a heap array.
                case "decrypt-into-key" -> {
                    try (Secret key = memory.allocate(EncryptionClient.KEY_LENGTH, out -> canary.withSegment(s -> {
                        MemorySegment.copy(s, 0, out, 0, EncryptionClient.KEY_LENGTH);
                        return null;
                    }))) {
                        byte[] plaintext = "not a secret".getBytes(StandardCharsets.UTF_8);
                        byte[] ciphertext = client.encrypt(key, KEY_ID, MemorySegment.ofArray(plaintext), CONTEXT);
                        byte[] out = new byte[EncryptionClient.plaintextLength(ciphertext)];
                        client.decryptInto(key, ciphertext, CONTEXT, MemorySegment.ofArray(out));
                        yield Arrays.equals(plaintext, out);
                    }
                }
                // The canary as the plaintext, decrypted by decryptInto into native memory, which is then wiped.
                case "decrypt-into-native" -> {
                    try (Secret key = client.generateKey();
                         Arena arena = Arena.ofConfined()) {
                        byte[] ciphertext = client.encrypt(key, KEY_ID, canary, CONTEXT);
                        MemorySegment out = arena.allocate(EncryptionClient.plaintextLength(ciphertext));
                        client.decryptInto(key, ciphertext, CONTEXT, out);
                        boolean same = canary.withSegment(s -> s.mismatch(out) == -1);
                        out.fill((byte) 0);
                        yield same;
                    }
                }
                default -> throw new IllegalArgumentException(mode);
            };
            System.out.println("ROUND TRIP " + ok);
        }
        HeapDump.dump(dump);
    }

    /** Encrypts {@code plaintext} into a heap array (ciphertext is not secret), decrypts it, and compares. */
    private static boolean roundTrip(EncryptionClient client, Secret key, Secret plaintext) {
        byte[] ciphertext = client.encrypt(key, KEY_ID, plaintext, CONTEXT);
        try (Secret decrypted = client.decrypt(key, ciphertext, CONTEXT)) {
            return decrypted.contentEquals(plaintext);
        }
    }

    private static Secret readGuarded(SecretMemory memory, Path file) throws IOException {
        try (FileChannel channel = FileChannel.open(file)) {
            return memory.allocate(channel.size(), segment -> {
                ByteBuffer buffer = segment.asByteBuffer();
                try {
                    while (buffer.hasRemaining()) {
                        if (channel.read(buffer) < 0) {
                            throw new IllegalStateException("The file is shorter than it was");
                        }
                    }
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
        }
    }
}
