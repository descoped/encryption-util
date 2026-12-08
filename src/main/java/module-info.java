/**
 * Authenticated encryption with AES-256-GCM and key derivation with Argon2id or PBKDF2, with keys, passwords and
 * plaintexts kept off the Java heap in safe-buffers' guarded memory, and the cryptography done by OpenSSL 3.
 *
 * <p>The library makes no restricted call itself: start the JVM with
 * {@code --enable-native-access=io.descoped.safe} (or {@code ALL-UNNAMED} on the class path) for safe-buffers.
 * {@code io.descoped.safe} is required transitively, because {@link io.descoped.safe.Secret} and
 * {@link io.descoped.safe.SecretMemory} are part of this module's API.
 */
module io.descoped.encryption.util {
    requires transitive io.descoped.safe;

    exports io.descoped.encryption.client;
}
