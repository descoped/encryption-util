package io.descoped.encryption.client.test;

import io.descoped.safe.test.support.HeapCanary;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The canary gate: a secret handled only through {@code EncryptionClient} (as the plaintext, encrypted and decrypted
 * again, or decrypted into native memory; as the key, of decrypt and of decryptInto; as the password of Argon2id and of
 * PBKDF2) leaves no copy on the Java heap, in a heap dump the child JVM takes after the operation. Each public path
 * that touches a key, a password or a plaintext has a case here.
 */
class HeapCanaryTest {

    private static final String SUBJECT = "io.descoped.encryption.util.test/"
            + "io.descoped.encryption.client.test.CanarySubject";

    @TempDir
    Path dir;

    @Test
    void thePlaintextStaysOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "plaintext").assertClean();
        assertTrue(run.output().contains("ROUND TRIP true"), run.output());
    }

    @Test
    void theKeyStaysOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "key").assertClean();
        assertTrue(run.output().contains("ROUND TRIP true"), run.output());
    }

    @Test
    void anArgon2idPasswordAndItsKeyStayOffTheHeap() throws Exception {
        assumeTrue(Argon2.available(), "Argon2id needs OpenSSL 3.2 or later");
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "argon2id").assertClean();
        assertTrue(run.output().contains("ROUND TRIP true"), run.output());
    }

    @Test
    void theKeyOfDecryptIntoStaysOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "decrypt-into-key").assertClean();
        assertTrue(run.output().contains("ROUND TRIP true"), run.output());
    }

    @Test
    void aPlaintextDecryptedIntoNativeMemoryStaysOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "decrypt-into-native").assertClean();
        assertTrue(run.output().contains("ROUND TRIP true"), run.output());
    }

    @Test
    void aPbkdf2PasswordAndItsKeyStayOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "pbkdf2").assertClean();
        assertTrue(run.output().contains("ROUND TRIP true"), run.output());
    }
}
