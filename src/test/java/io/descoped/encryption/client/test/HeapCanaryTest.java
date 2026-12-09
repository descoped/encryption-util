package io.descoped.encryption.client.test;

import io.descoped.safe.test.support.HeapCanary;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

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

    /** Each path, by the subject's mode for it. */
    @ParameterizedTest(name = "{0} stays off the heap")
    @ValueSource(strings = {"plaintext", "key", "decrypt-into-key", "decrypt-into-native", "pbkdf2"})
    void staysOffTheHeap(String mode) throws Exception {
        assertRoundTripIsClean(mode);
    }

    @Test
    void anArgon2idPasswordAndItsKeyStayOffTheHeap() throws Exception {
        assumeTrue(Argon2.available(), "Argon2id needs OpenSSL 3.2 or later");
        assertRoundTripIsClean("argon2id");
    }

    private void assertRoundTripIsClean(String mode) throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, mode).assertClean();
        assertTrue(run.output().contains("ROUND TRIP true"), run.output());
    }
}
