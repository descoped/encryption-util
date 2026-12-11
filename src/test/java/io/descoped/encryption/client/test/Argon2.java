package io.descoped.encryption.client.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Argon2id;

import java.lang.foreign.MemorySegment;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Argon2id needs OpenSSL 3.2 or later. Where it is missing (Ubuntu 24.04 and Debian 12 have 3.0), the Argon2id tests
 * are skipped, and reported as skipped, after checking that the library refuses with the expected message. CI sets
 * {@value #REQUIRE}, so there they must run.
 */
final class Argon2 {

    /** Set where OpenSSL 3.2 or later must be found, so the Argon2id tests cannot pass by being skipped. */
    static final String REQUIRE = "ENCRYPTION_UTIL_REQUIRE_ARGON2";

    private static final boolean AVAILABLE = probe();

    private Argon2() {
    }

    /** Skips the calling test unless Argon2id is available; fails it if Argon2id is required but missing. */
    static void assumeAvailable() {
        assumeTrue(AVAILABLE, "Argon2id is not available: it needs OpenSSL 3.2 or later, not the FIPS provider alone");
    }

    /** Whether Argon2id is available here, for a subject that runs it in a child JVM. */
    static boolean available() {
        return AVAILABLE;
    }

    private static boolean probe() {
        try (SecretMemory memory = SecretMemory.create(Map.of());
             Secret password = memory.fromBytes(new byte[]{1});
             var _ = Argon2id.derive(memory, password, MemorySegment.ofArray(new byte[16]),
                     new Argon2id.Parameters(Argon2id.Parameters.MIN_MEMORY_KIB, 2, 1), 16)) {
            return true;
        } catch (SafeBuffersException e) {
            // safe-buffers' Capability refuses an OpenSSL older than 3.2 with "Argon2id needs OpenSSL 3.2 or later;
            // ...", and a newer one without the algorithm (the FIPS provider alone) with "Argon2id is not available
            // in ...".
            String message = e.getMessage();
            assertTrue(message.startsWith("Argon2id needs OpenSSL 3.2 or later")
                    || message.startsWith("Argon2id is not available in OpenSSL"), message);
            if (System.getenv(REQUIRE) != null) {
                fail(REQUIRE + " is set, but " + e.getMessage());
            }
            return false;
        }
    }
}
