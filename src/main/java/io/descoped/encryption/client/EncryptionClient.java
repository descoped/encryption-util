package io.descoped.encryption.client;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Aes256Gcm;
import io.descoped.safe.crypto.Argon2id;
import io.descoped.safe.crypto.AuthenticationException;
import io.descoped.safe.crypto.Pbkdf2;
import io.descoped.safe.crypto.RandomBytes;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.List;
import java.util.Objects;

/**
 * Authenticated encryption with AES-256-GCM, and key derivation from a password with Argon2id or PBKDF2-HMAC-SHA256,
 * with every key, password and plaintext kept off the Java heap.
 *
 * <p>Keys, passwords and decrypted plaintexts are {@link Secret}s in guarded native memory (safe-buffers), and the
 * cryptography runs in OpenSSL on that memory in place: no key or plaintext is ever copied into a Java array. Only the
 * ciphertext, the salt and the associated data, which are not secret, are Java arrays.
 *
 * <p>Plaintext that is not secret, such as documents encrypted at rest, may be given as a heap segment to
 * {@link #encrypt(Secret, MemorySegment, byte[])}, and decrypted into one, or any segment of the caller's, with
 * {@link #decryptInto(Secret, byte[], byte[], MemorySegment)}, which uses no guarded memory.
 *
 * <p>Every call to {@link #encrypt(Secret, MemorySegment, byte[])} uses a fresh random 96-bit nonce, made by OpenSSL's
 * generator and never by the caller, and produces a self-describing ciphertext in format 2:
 *
 * <pre>
 * +---------+------------------+----------------------+-------------------+
 * | 0x02    | nonce (12 bytes) | encrypted data       | GCM tag (16 bytes)|
 * +---------+------------------+----------------------+-------------------+
 * </pre>
 *
 * <p>The 13-byte header (format byte and nonce) is authenticated together with the caller's optional associated
 * data, so the format byte cannot be changed without decryption failing. Any other format byte is refused.
 *
 * <p>Instances are immutable and thread-safe. The keys and plaintexts this client returns are allocated in the
 * {@link SecretMemory} given to the constructor; close each when it is no longer needed.
 *
 * <p>With random nonces, a single key should encrypt no more than 2<sup>32</sup> messages (NIST SP 800-38D, section
 * 8.3). Rotate the key long before that.
 */
public final class EncryptionClient {

    /** The length of a key, in bytes: AES-256. */
    public static final int KEY_LENGTH = Aes256Gcm.KEY_LENGTH;

    /**
     * Shortest accepted salt, in bytes (128 bits, NIST SP 800-132). {@link #generateSalt()} returns salts of this
     * length.
     */
    public static final int SALT_LENGTH = 16;

    /**
     * The Argon2id cost used by {@link #deriveKey(Secret, byte[])}: RFC 9106's second recommended option, 64 MiB of
     * memory, 3 passes and 4 lanes.
     */
    public static final Argon2id.Parameters ARGON2ID_PARAMETERS = Argon2id.Parameters.RECOMMENDED;

    /**
     * PBKDF2-HMAC-SHA256 iterations used by {@link #deriveKeyWithPbkdf2(Secret, byte[])}: the OWASP Password Storage
     * Cheat Sheet recommendation. It is also the fewest accepted.
     */
    public static final int PBKDF2_ITERATIONS = 600_000;

    static final byte FORMAT_2 = 2;
    static final int NONCE_LENGTH = Aes256Gcm.NONCE_LENGTH;
    static final int TAG_LENGTH = Aes256Gcm.TAG_LENGTH;
    static final int HEADER_LENGTH = 1 + NONCE_LENGTH;

    /** The longest plaintext whose ciphertext still fits in a Java array (which may be a few bytes short of 2 GiB). */
    private static final long MAX_PLAINTEXT_LENGTH = Integer.MAX_VALUE - 8L - HEADER_LENGTH - TAG_LENGTH;

    private static final byte[] NO_DATA = new byte[0];

    private final SecretMemory memory;

    /**
     * Creates a client whose keys and plaintexts are allocated in {@code memory}.
     *
     * @param memory the guarded memory for the keys this client generates and derives, and the plaintexts it
     *               decrypts; owned by the caller, who closes it after the secrets in it
     */
    public EncryptionClient(SecretMemory memory) {
        this.memory = Objects.requireNonNull(memory, "memory");
    }

    /**
     * Generates a random AES-256 key, straight into guarded memory from OpenSSL's private generator. Prefer a random
     * key, kept in a key management system, to a key derived from a password.
     *
     * @return a new {@value #KEY_LENGTH}-byte key, to close when it is no longer needed
     * @throws SafeBuffersException if OpenSSL 3 is not found, or its generator fails
     */
    public Secret generateKey() {
        return RandomBytes.secret(memory, KEY_LENGTH);
    }

    /**
     * Generates a random salt for {@link #deriveKey(Secret, byte[])}. The salt is not secret; store it next to the
     * ciphertext.
     *
     * @return {@value #SALT_LENGTH} random bytes
     * @throws SafeBuffersException if OpenSSL 3 is not found, or its generator fails
     */
    public byte[] generateSalt() {
        byte[] salt = new byte[SALT_LENGTH];
        RandomBytes.fill(MemorySegment.ofArray(salt));
        return salt;
    }

    /**
     * Derives a key from a password with Argon2id and {@link #ARGON2ID_PARAMETERS}. The same password and salt always
     * give the same key. Argon2id needs OpenSSL 3.2 or later.
     *
     * @param password the password, for example from {@link SecretMemory#fromChars(char[])} (UTF-8); not empty
     * @param salt     at least {@value #SALT_LENGTH} bytes, unique per password
     * @return the derived {@value #KEY_LENGTH}-byte key, to close when it is no longer needed
     * @throws IllegalArgumentException if the password is empty or the salt is too short
     * @throws SafeBuffersException     if OpenSSL 3.2 or later is not found, or it fails
     */
    public Secret deriveKey(Secret password, byte[] salt) {
        return deriveKey(password, salt, ARGON2ID_PARAMETERS);
    }

    /**
     * Derives a key from a password with Argon2id at the given cost. The same password, salt and cost always give the
     * same key, so store the cost with the salt. Argon2id needs OpenSSL 3.2 or later.
     *
     * @param password   the password, for example from {@link SecretMemory#fromChars(char[])} (UTF-8); not empty
     * @param salt       at least {@value #SALT_LENGTH} bytes, unique per password
     * @param parameters the cost: memory, passes and lanes, at least OWASP's minimum (which the type enforces)
     * @return the derived {@value #KEY_LENGTH}-byte key, to close when it is no longer needed
     * @throws IllegalArgumentException if the password is empty or the salt is too short
     * @throws SafeBuffersException     if OpenSSL 3.2 or later is not found, or it fails
     */
    public Secret deriveKey(Secret password, byte[] salt, Argon2id.Parameters parameters) {
        checkPassword(password);
        checkSalt(salt);
        Objects.requireNonNull(parameters, "parameters");
        return Argon2id.derive(memory, password, MemorySegment.ofArray(salt), parameters, KEY_LENGTH);
    }

    /**
     * Derives a key from a password with PBKDF2-HMAC-SHA256 and {@value #PBKDF2_ITERATIONS} iterations, for platforms
     * that must use a FIPS 140 approved function. Prefer {@link #deriveKey(Secret, byte[])}: Argon2id makes guessing
     * passwords far more expensive.
     *
     * @param password the password, for example from {@link SecretMemory#fromChars(char[])} (UTF-8); not empty
     * @param salt     at least {@value #SALT_LENGTH} bytes, unique per password
     * @return the derived {@value #KEY_LENGTH}-byte key, to close when it is no longer needed
     * @throws IllegalArgumentException if the password is empty or the salt is too short
     * @throws SafeBuffersException     if OpenSSL 3 is not found, or it fails
     */
    public Secret deriveKeyWithPbkdf2(Secret password, byte[] salt) {
        return deriveKeyWithPbkdf2(password, salt, PBKDF2_ITERATIONS);
    }

    /**
     * Derives a key from a password with PBKDF2-HMAC-SHA256 and the given number of iterations.
     *
     * @param password   the password, for example from {@link SecretMemory#fromChars(char[])} (UTF-8); not empty
     * @param salt       at least {@value #SALT_LENGTH} bytes, unique per password
     * @param iterations at least {@value #PBKDF2_ITERATIONS}
     * @return the derived {@value #KEY_LENGTH}-byte key, to close when it is no longer needed
     * @throws IllegalArgumentException if the password is empty, the salt is too short or the iteration count is too
     *                                  low
     * @throws SafeBuffersException     if OpenSSL 3 is not found, or it fails
     */
    public Secret deriveKeyWithPbkdf2(Secret password, byte[] salt, int iterations) {
        checkPassword(password);
        checkSalt(salt);
        if (iterations < PBKDF2_ITERATIONS) {
            throw new IllegalArgumentException("Iterations must be at least " + PBKDF2_ITERATIONS + ", was " + iterations);
        }
        return Pbkdf2.derive(memory, password, MemorySegment.ofArray(salt), iterations, KEY_LENGTH);
    }

    /**
     * Encrypts and authenticates a secret. Same as {@link #encrypt(Secret, Secret, byte[])} without associated data.
     *
     * @param key       a {@value #KEY_LENGTH}-byte key
     * @param plaintext the secret to encrypt; may be empty
     * @return the ciphertext in format 2, {@code plaintext.length() + 29} bytes
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, or the plaintext is too large
     * @throws EncryptionException      if OpenSSL cannot encrypt
     */
    public byte[] encrypt(Secret key, Secret plaintext) {
        return encrypt(key, plaintext, NO_DATA);
    }

    /**
     * Encrypts and authenticates a secret, and binds it to associated data, as
     * {@link #encrypt(Secret, MemorySegment, byte[])} does. The plaintext is read where it is, in guarded memory.
     *
     * @param key            a {@value #KEY_LENGTH}-byte key
     * @param plaintext      the secret to encrypt; may be empty
     * @param associatedData data to authenticate but not encrypt; may be empty
     * @return the ciphertext in format 2, {@code plaintext.length() + 29} bytes
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, or the plaintext is too large
     * @throws EncryptionException      if OpenSSL cannot encrypt
     */
    public byte[] encrypt(Secret key, Secret plaintext, byte[] associatedData) {
        Objects.requireNonNull(plaintext, "plaintext");
        return plaintext.withSegment(segment -> encrypt(key, segment, associatedData));
    }

    /**
     * Encrypts and authenticates data. Same as {@link #encrypt(Secret, MemorySegment, byte[])} without associated
     * data.
     *
     * @param key       a {@value #KEY_LENGTH}-byte key
     * @param plaintext the data to encrypt, native or heap memory; may be empty
     * @return the ciphertext in format 2, {@code plaintext.byteSize() + 29} bytes
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, or the plaintext is too large
     * @throws EncryptionException      if OpenSSL cannot encrypt
     */
    public byte[] encrypt(Secret key, MemorySegment plaintext) {
        return encrypt(key, plaintext, NO_DATA);
    }

    /**
     * Encrypts and authenticates data, and binds it to associated data. The associated data is not encrypted and not
     * part of the result, but the same bytes must be given to {@link #decrypt(Secret, byte[], byte[])}. Use it for
     * context the ciphertext belongs to, such as a record id or a tenant, so a ciphertext cannot be moved to another
     * record unnoticed.
     *
     * <p>The plaintext may be native memory (a secret's segment) or a heap segment
     * ({@code MemorySegment.ofArray(bytes)}) for data that is not secret; it is read where it is, never copied.
     *
     * @param key            a {@value #KEY_LENGTH}-byte key
     * @param plaintext      the data to encrypt, native or heap memory; may be empty
     * @param associatedData data to authenticate but not encrypt; may be empty
     * @return the ciphertext in format 2, {@code plaintext.byteSize() + 29} bytes
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, or the plaintext is too large
     * @throws EncryptionException      if OpenSSL cannot encrypt
     */
    public byte[] encrypt(Secret key, MemorySegment plaintext, byte[] associatedData) {
        checkKey(key);
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(associatedData, "associatedData");
        if (plaintext.byteSize() > MAX_PLAINTEXT_LENGTH) {
            throw new IllegalArgumentException("Plaintext is too large for one ciphertext: " + plaintext.byteSize()
                    + " bytes, at most " + MAX_PLAINTEXT_LENGTH);
        }
        byte[] out = new byte[HEADER_LENGTH + (int) plaintext.byteSize() + TAG_LENGTH];
        MemorySegment ciphertext = MemorySegment.ofArray(out);
        ciphertext.set(ValueLayout.JAVA_BYTE, 0, FORMAT_2);
        try {
            Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
            nonce.copyTo(ciphertext.asSlice(1, NONCE_LENGTH));
            List<MemorySegment> aad = associatedData(ciphertext, associatedData);
            key.withSegment(k -> {
                Aes256Gcm.encrypt(k, nonce, aad, plaintext, ciphertext.asSlice(HEADER_LENGTH));
                return null;
            });
            return out;
        } catch (SafeBuffersException e) {
            throw new EncryptionException("Encryption failed", e);
        }
    }

    /**
     * Verifies and decrypts a ciphertext made by {@link #encrypt(Secret, MemorySegment)}. Same as
     * {@link #decrypt(Secret, byte[], byte[])} without associated data.
     *
     * @param key        the key the data was encrypted with
     * @param ciphertext a ciphertext in format 2
     * @return the plaintext, in guarded memory, to close when it is no longer needed
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes
     * @throws DecryptionException      if the ciphertext is malformed, in another format, was encrypted with another
     *                                  key or associated data, or has been changed
     * @throws SafeBuffersException     if guarded memory for the plaintext cannot be allocated, or OpenSSL 3 is not
     *                                  found or fails; the ciphertext may be intact
     */
    public Secret decrypt(Secret key, byte[] ciphertext) {
        return decrypt(key, ciphertext, NO_DATA);
    }

    /**
     * Verifies and decrypts a ciphertext made by {@link #encrypt(Secret, MemorySegment, byte[])}. The
     * plaintext is written into guarded memory, and nothing of it is returned or left anywhere unless the whole
     * ciphertext and the associated data are authentic.
     *
     * @param key            the key the data was encrypted with
     * @param ciphertext     a ciphertext in format 2
     * @param associatedData the associated data given to encrypt; may be empty
     * @return the plaintext, in guarded memory, to close when it is no longer needed
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes
     * @throws DecryptionException      if the ciphertext is malformed, in another format, was encrypted with another
     *                                  key or associated data, or has been changed
     * @throws SafeBuffersException     if guarded memory for the plaintext cannot be allocated, or OpenSSL 3 is not
     *                                  found or fails; the ciphertext may be intact
     */
    public Secret decrypt(Secret key, byte[] ciphertext, byte[] associatedData) {
        checkKey(key);
        Objects.requireNonNull(associatedData, "associatedData");
        plaintextLength(ciphertext);
        MemorySegment segment = MemorySegment.ofArray(ciphertext);
        try {
            return Aes256Gcm.decrypt(memory, key, segment.asSlice(1, NONCE_LENGTH),
                    associatedData(segment, associatedData), segment.asSlice(HEADER_LENGTH));
        } catch (AuthenticationException e) {
            throw authenticationFailed(e);
        }
    }

    /**
     * Verifies and decrypts a ciphertext made by {@link #encrypt(Secret, MemorySegment)} into the caller's memory.
     * Same as {@link #decryptInto(Secret, byte[], byte[], MemorySegment)} without associated data.
     *
     * @param key        the key the data was encrypted with
     * @param ciphertext a ciphertext in format 2
     * @param plaintext  where the plaintext goes, heap or native, at least {@link #plaintextLength(byte[])} bytes
     * @return the number of bytes written, {@link #plaintextLength(byte[])}
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, or {@code plaintext} is too
     *                                  small, read-only, or overlaps the ciphertext or the associated data
     * @throws DecryptionException      if the ciphertext is malformed, in another format, was encrypted with another
     *                                  key or associated data, or has been changed
     * @throws SafeBuffersException     if OpenSSL 3 is not found, or it fails; the ciphertext may be intact
     */
    public int decryptInto(Secret key, byte[] ciphertext, MemorySegment plaintext) {
        return decryptInto(key, ciphertext, NO_DATA, plaintext);
    }

    /**
     * Verifies and decrypts a ciphertext made by {@link #encrypt(Secret, MemorySegment, byte[])} into the caller's
     * memory, for plaintext that is not secret, such as documents or records encrypted at rest. Unlike
     * {@link #decrypt(Secret, byte[], byte[])} it uses no guarded memory, so the plaintext's size is not bounded by the
     * locked-memory limit; the key is still read in place, in guarded memory. A heap segment
     * ({@code MemorySegment.ofArray(bytes)}) puts the plaintext on the Java heap: the caller's choice, for data that is
     * not secret.
     *
     * <p>The first {@link #plaintextLength(byte[])} bytes of {@code plaintext} receive the plaintext; the rest is not
     * touched. When the call throws, {@code plaintext} holds nothing of the plaintext: a malformed or foreign
     * ciphertext, a wrong key length, or a destination that is too small, read-only or overlaps an input is refused
     * before anything is written, and when authentication fails, what was decrypted is zeroed before the exception.
     * A heap destination receives the plaintext only once it is authentic: it is decrypted into native memory of its
     * own first (twice the plaintext's size during the call). A native destination receives it directly, and until
     * the call returns may hold data that is not yet authentic, so let no other thread read it during the call.
     *
     * @param key            the key the data was encrypted with
     * @param ciphertext     a ciphertext in format 2
     * @param associatedData the associated data given to encrypt; may be empty
     * @param plaintext      where the plaintext goes, heap or native, at least {@link #plaintextLength(byte[])} bytes
     * @return the number of bytes written, {@link #plaintextLength(byte[])}
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, or {@code plaintext} is too
     *                                  small, read-only, or overlaps the ciphertext or the associated data
     * @throws DecryptionException      if the ciphertext is malformed, in another format, was encrypted with another
     *                                  key or associated data, or has been changed
     * @throws SafeBuffersException     if OpenSSL 3 is not found, or it fails; the ciphertext may be intact
     */
    public int decryptInto(Secret key, byte[] ciphertext, byte[] associatedData, MemorySegment plaintext) {
        checkKey(key);
        Objects.requireNonNull(associatedData, "associatedData");
        Objects.requireNonNull(plaintext, "plaintext");
        int length = plaintextLength(ciphertext);
        if (plaintext.isReadOnly()) {
            throw new IllegalArgumentException("The plaintext's segment is read-only");
        }
        if (plaintext.byteSize() < length) {
            throw new IllegalArgumentException("The plaintext needs " + length + " bytes, the segment has "
                    + plaintext.byteSize());
        }
        MemorySegment segment = MemorySegment.ofArray(ciphertext);
        MemorySegment out = plaintext.asSlice(0, length);
        // Decrypting over the ciphertext or the associated data would corrupt the plaintext (OpenSSL reads behind
        // where it writes), and a failed tag would then wipe the caller's input.
        if (segment.asOverlappingSlice(out).isPresent()
                || MemorySegment.ofArray(associatedData).asOverlappingSlice(out).isPresent()) {
            throw new IllegalArgumentException("The plaintext's segment overlaps the ciphertext or the associated data");
        }
        List<MemorySegment> aad = associatedData(segment, associatedData);
        try {
            if (out.isNative()) {
                decryptBody(key, segment, aad, out);
            } else {
                // OpenSSL writes a heap array chunk by chunk before the tag is checked, and the garbage collector may
                // move the array in between, leaving copies a wipe cannot reach. So the plaintext is decrypted into
                // native memory of its own (not guarded, so not bounded by the locked-memory limit), and reaches the
                // heap only once it is authentic.
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment buffer = arena.allocate(length);
                    try {
                        decryptBody(key, segment, aad, buffer);
                        MemorySegment.copy(buffer, 0, out, 0, length);
                    } finally {
                        buffer.fill((byte) 0);
                    }
                }
            }
            return length;
        } catch (AuthenticationException e) {
            throw authenticationFailed(e);
        }
    }

    /** Decrypts format 2's body into {@code out}, native memory; safe-buffers zeroes it unless the tag verifies. */
    private static void decryptBody(Secret key, MemorySegment ciphertext, List<MemorySegment> aad, MemorySegment out) {
        key.withSegment(k -> {
            Aes256Gcm.decrypt(k, ciphertext.asSlice(1, NONCE_LENGTH), aad, ciphertext.asSlice(HEADER_LENGTH), out);
            return null;
        });
    }

    /**
     * The length of the plaintext in a ciphertext, for sizing the destination of
     * {@link #decryptInto(Secret, byte[], byte[], MemorySegment)}: the ciphertext's length less 29 bytes. It checks
     * the length and the format byte only; whether the ciphertext is authentic is known only when it is decrypted.
     *
     * @param ciphertext a ciphertext in format 2
     * @return the plaintext's length in bytes
     * @throws DecryptionException if the ciphertext is too short or in another format
     */
    public static int plaintextLength(byte[] ciphertext) {
        Objects.requireNonNull(ciphertext, "ciphertext");
        if (ciphertext.length < HEADER_LENGTH + TAG_LENGTH) {
            throw new DecryptionException("Ciphertext is too short: " + ciphertext.length + " bytes");
        }
        byte format = ciphertext[0];
        if (format != FORMAT_2) {
            throw new DecryptionException("Unsupported ciphertext format: " + format);
        }
        return ciphertext.length - HEADER_LENGTH - TAG_LENGTH;
    }

    private static DecryptionException authenticationFailed(AuthenticationException e) {
        return new DecryptionException("Authentication failed: wrong key or associated data, or the ciphertext was changed", e);
    }

    /** The associated data of format 2: the 13-byte header first, then the caller's, if any. */
    private static List<MemorySegment> associatedData(MemorySegment ciphertext, byte[] associatedData) {
        MemorySegment header = ciphertext.asSlice(0, HEADER_LENGTH);
        return associatedData.length == 0 ? List.of(header) : List.of(header, MemorySegment.ofArray(associatedData));
    }

    private static void checkKey(Secret key) {
        Objects.requireNonNull(key, "key");
        if (key.length() != KEY_LENGTH) {
            throw new IllegalArgumentException("Key must be " + KEY_LENGTH + " bytes for AES-256, was " + key.length());
        }
    }

    private static void checkPassword(Secret password) {
        Objects.requireNonNull(password, "password");
        if (password.length() == 0) {
            throw new IllegalArgumentException("Password cannot be empty");
        }
    }

    private static void checkSalt(byte[] salt) {
        Objects.requireNonNull(salt, "salt");
        if (salt.length < SALT_LENGTH) {
            throw new IllegalArgumentException("Salt must be at least " + SALT_LENGTH + " bytes, was " + salt.length);
        }
    }
}
