package io.descoped.encryption.client;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Argon2id;
import io.descoped.safe.crypto.AuthenticationException;
import io.descoped.safe.crypto.Pbkdf2;
import io.descoped.safe.crypto.RandomBytes;
import io.descoped.safe.crypto.XAes256Gcm;

import java.lang.foreign.MemorySegment;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Authenticated encryption with XAES-256-GCM, and key derivation from a password with Argon2id or PBKDF2-HMAC-SHA256,
 * with every key, password and plaintext kept off the Java heap.
 *
 * <p>Keys, passwords and decrypted plaintexts are {@link Secret}s in guarded native memory (safe-buffers), and the
 * cryptography runs in OpenSSL on that memory in place: no key or plaintext is ever copied into a Java array. Only the
 * ciphertext, the key id, the salt and the associated data, which are not secret, are Java arrays.
 *
 * <p>Plaintext that is not secret, such as documents encrypted at rest, may be given as a heap segment to
 * {@link #encrypt(Secret, byte[], MemorySegment, byte[])}, and decrypted into one, or any segment of the caller's,
 * with {@link #decryptInto(Secret, byte[], byte[], MemorySegment)}, which uses no guarded memory.
 *
 * <p>Every call to {@link #encrypt(Secret, byte[], MemorySegment, byte[])} uses a fresh random 192-bit nonce, made by
 * OpenSSL's generator and never by the caller, and produces a self-describing ciphertext in format 3:
 *
 * <pre>
 * +------+------------+------------------+------------------+----------------+--------------------+
 * | 0x03 | k (1 byte) | key id (k bytes) | nonce (24 bytes) | encrypted data | GCM tag (16 bytes) |
 * +------+------------+------------------+------------------+----------------+--------------------+
 * </pre>
 *
 * <p>XAES-256-GCM (C2SP) derives a key for each message from the key and half of the nonce, and encrypts with
 * AES-256-GCM under it, so one key can safely encrypt about 2<sup>80</sup> messages with random nonces, where
 * AES-256-GCM's 96-bit nonces allow 2<sup>32</sup>.
 *
 * <p>The key id, at most {@value #MAX_KEY_ID_LENGTH} bytes and possibly empty, names the key for a reader that holds
 * several, so keys can be rotated: {@link #keyId(byte[])} reads it, and the caller picks the key. It is not secret.
 * The header (format byte, key id length, key id and nonce) is authenticated together with the caller's optional
 * associated data, so none of it can be changed without decryption failing. Any other format byte is refused.
 *
 * <p>Instances are immutable and thread-safe. The keys and plaintexts this client returns are allocated in the
 * {@link SecretMemory} given to the constructor; close each when it is no longer needed.
 */
public final class EncryptionClient {

    /** The length of a key, in bytes: AES-256. */
    public static final int KEY_LENGTH = XAes256Gcm.KEY_LENGTH;

    /** The longest key id, in bytes. */
    public static final int MAX_KEY_ID_LENGTH = 64;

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

    static final byte FORMAT_3 = 3;
    static final int NONCE_LENGTH = XAes256Gcm.NONCE_LENGTH;
    static final int TAG_LENGTH = XAes256Gcm.TAG_LENGTH;
    /** Format byte and key id length; then the key id, then the nonce. */
    private static final int FIXED_HEADER_LENGTH = 2;

    /** Parameter names in null checks' messages. */
    private static final String PLAINTEXT = "plaintext";
    private static final String ASSOCIATED_DATA = "associatedData";

    /** The longest ciphertext a Java array holds (which may be a few bytes short of 2 GiB). */
    private static final long MAX_CIPHERTEXT_LENGTH = Integer.MAX_VALUE - 8L;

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
     * @throws SafeBuffersException if OpenSSL's generator is not available ({@code Capability.RANDOM}), or it fails
     */
    public Secret generateKey() {
        return RandomBytes.secret(memory, KEY_LENGTH);
    }

    /**
     * Generates a random salt for {@link #deriveKey(Secret, byte[])}. The salt is not secret; store it next to the
     * ciphertext.
     *
     * @return {@value #SALT_LENGTH} random bytes
     * @throws SafeBuffersException if OpenSSL's generator is not available ({@code Capability.RANDOM}), or it fails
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
     * @throws SafeBuffersException     if Argon2id is not available ({@code Capability.ARGON2ID}: OpenSSL 3.2 or later,
     *                                  and not OpenSSL's FIPS provider alone), or it fails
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
     * @throws SafeBuffersException     if Argon2id is not available ({@code Capability.ARGON2ID}: OpenSSL 3.2 or later,
     *                                  and not OpenSSL's FIPS provider alone), or it fails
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
     * @throws SafeBuffersException     if PBKDF2 is not available ({@code Capability.PBKDF2}), or it fails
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
     * @throws SafeBuffersException     if PBKDF2 is not available ({@code Capability.PBKDF2}), or it fails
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
     * Encrypts and authenticates a secret. Same as {@link #encrypt(Secret, byte[], Secret, byte[])} without associated
     * data.
     *
     * @param key       a {@value #KEY_LENGTH}-byte key
     * @param keyId     the key's id, stored in the ciphertext; at most {@value #MAX_KEY_ID_LENGTH} bytes, may be empty
     * @param plaintext the secret to encrypt; may be empty
     * @return the ciphertext in format 3, {@code plaintext.length() + keyId.length + 42} bytes
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, the key id is too long, or the
     *                                  plaintext is too large
     * @throws EncryptionException      if OpenSSL cannot encrypt, also when OpenSSL's generator or AES-256-GCM is not
     *                                  available ({@code Capability.RANDOM}, {@code Capability.AES_256_GCM})
     */
    public byte[] encrypt(Secret key, byte[] keyId, Secret plaintext) {
        return encrypt(key, keyId, plaintext, NO_DATA);
    }

    /**
     * Encrypts and authenticates a secret, and binds it to associated data, as
     * {@link #encrypt(Secret, byte[], MemorySegment, byte[])} does. The plaintext is read where it is, in guarded
     * memory.
     *
     * @param key            a {@value #KEY_LENGTH}-byte key
     * @param keyId          the key's id, stored in the ciphertext; at most {@value #MAX_KEY_ID_LENGTH} bytes, may be
     *                       empty
     * @param plaintext      the secret to encrypt; may be empty
     * @param associatedData data to authenticate but not encrypt; may be empty
     * @return the ciphertext in format 3, {@code plaintext.length() + keyId.length + 42} bytes
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, the key id is too long, or the
     *                                  plaintext is too large
     * @throws EncryptionException      if OpenSSL cannot encrypt, also when OpenSSL's generator or AES-256-GCM is not
     *                                  available ({@code Capability.RANDOM}, {@code Capability.AES_256_GCM})
     */
    public byte[] encrypt(Secret key, byte[] keyId, Secret plaintext, byte[] associatedData) {
        Objects.requireNonNull(plaintext, PLAINTEXT);
        return plaintext.withSegment(segment -> encrypt(key, keyId, segment, associatedData));
    }

    /**
     * Encrypts and authenticates data. Same as {@link #encrypt(Secret, byte[], MemorySegment, byte[])} without
     * associated data.
     *
     * @param key       a {@value #KEY_LENGTH}-byte key
     * @param keyId     the key's id, stored in the ciphertext; at most {@value #MAX_KEY_ID_LENGTH} bytes, may be empty
     * @param plaintext the data to encrypt, native or heap memory; may be empty
     * @return the ciphertext in format 3, {@code plaintext.byteSize() + keyId.length + 42} bytes
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, the key id is too long, or the
     *                                  plaintext is too large
     * @throws EncryptionException      if OpenSSL cannot encrypt, also when OpenSSL's generator or AES-256-GCM is not
     *                                  available ({@code Capability.RANDOM}, {@code Capability.AES_256_GCM})
     */
    public byte[] encrypt(Secret key, byte[] keyId, MemorySegment plaintext) {
        return encrypt(key, keyId, plaintext, NO_DATA);
    }

    /**
     * Encrypts and authenticates data, and binds it to associated data. The associated data is not encrypted and not
     * part of the result, but the same bytes must be given to {@link #decrypt(Secret, byte[], byte[])}. Use it for
     * context the ciphertext belongs to, such as a record id or a tenant, so a ciphertext cannot be moved to another
     * record unnoticed.
     *
     * <p>The key id is stored in the ciphertext's header, authenticated, so a reader holding several keys can tell
     * which one to use ({@link #keyId(byte[])}). It names the key; it is not secret and never key material.
     *
     * <p>The plaintext may be native memory (a secret's segment) or a heap segment
     * ({@code MemorySegment.ofArray(bytes)}) for data that is not secret; it is read where it is, never copied.
     *
     * @param key            a {@value #KEY_LENGTH}-byte key
     * @param keyId          the key's id, stored in the ciphertext; at most {@value #MAX_KEY_ID_LENGTH} bytes, may be
     *                       empty
     * @param plaintext      the data to encrypt, native or heap memory; may be empty
     * @param associatedData data to authenticate but not encrypt; may be empty
     * @return the ciphertext in format 3, {@code plaintext.byteSize() + keyId.length + 42} bytes
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, the key id is too long, or the
     *                                  plaintext is too large
     * @throws EncryptionException      if OpenSSL cannot encrypt, also when OpenSSL's generator or AES-256-GCM is not
     *                                  available ({@code Capability.RANDOM}, {@code Capability.AES_256_GCM})
     */
    public byte[] encrypt(Secret key, byte[] keyId, MemorySegment plaintext, byte[] associatedData) {
        checkKey(key);
        Objects.requireNonNull(keyId, "keyId");
        Objects.requireNonNull(plaintext, PLAINTEXT);
        Objects.requireNonNull(associatedData, ASSOCIATED_DATA);
        if (keyId.length > MAX_KEY_ID_LENGTH) {
            throw new IllegalArgumentException("A key id is at most " + MAX_KEY_ID_LENGTH + " bytes, was "
                    + keyId.length);
        }
        int headerLength = FIXED_HEADER_LENGTH + keyId.length + NONCE_LENGTH;
        long maxPlaintextLength = MAX_CIPHERTEXT_LENGTH - headerLength - TAG_LENGTH;
        if (plaintext.byteSize() > maxPlaintextLength) {
            throw new IllegalArgumentException("Plaintext is too large for one ciphertext: " + plaintext.byteSize()
                    + " bytes, at most " + maxPlaintextLength);
        }
        byte[] out = new byte[headerLength + (int) plaintext.byteSize() + TAG_LENGTH];
        MemorySegment ciphertext = MemorySegment.ofArray(out);
        out[0] = FORMAT_3;
        out[1] = (byte) keyId.length;
        System.arraycopy(keyId, 0, out, FIXED_HEADER_LENGTH, keyId.length);
        try {
            XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
            nonce.copyTo(nonceOf(ciphertext, headerLength));
            List<MemorySegment> aad = associatedData(ciphertext, headerLength, associatedData);
            key.withSegment(k -> {
                XAes256Gcm.encrypt(k, nonce, aad, plaintext, ciphertext.asSlice(headerLength));
                return null;
            });
            return out;
        } catch (SafeBuffersException e) {
            throw new EncryptionException("Encryption failed", e);
        }
    }

    /**
     * Verifies and decrypts a ciphertext made by {@link #encrypt(Secret, byte[], MemorySegment)}. Same as
     * {@link #decrypt(Secret, byte[], byte[])} without associated data.
     *
     * @param key        the key the data was encrypted with
     * @param ciphertext a ciphertext in format 3
     * @return the plaintext, in guarded memory, to close when it is no longer needed
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes
     * @throws DecryptionException      if the ciphertext is malformed, in another format, was encrypted with another
     *                                  key or associated data, or has been changed
     * @throws SafeBuffersException     if guarded memory for the plaintext cannot be allocated, AES-256-GCM is not
     *                                  available ({@code Capability.AES_256_GCM}), or OpenSSL fails; the ciphertext
     *                                  may be intact
     */
    public Secret decrypt(Secret key, byte[] ciphertext) {
        return decrypt(key, ciphertext, NO_DATA);
    }

    /**
     * Verifies and decrypts a ciphertext made by {@link #encrypt(Secret, byte[], MemorySegment, byte[])}. The
     * plaintext is written into guarded memory, and nothing of it is returned or left anywhere unless the whole
     * ciphertext and the associated data are authentic.
     *
     * @param key            the key the data was encrypted with
     * @param ciphertext     a ciphertext in format 3
     * @param associatedData the associated data given to encrypt; may be empty
     * @return the plaintext, in guarded memory, to close when it is no longer needed
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes
     * @throws DecryptionException      if the ciphertext is malformed, in another format, was encrypted with another
     *                                  key or associated data, or has been changed
     * @throws SafeBuffersException     if guarded memory for the plaintext cannot be allocated, AES-256-GCM is not
     *                                  available ({@code Capability.AES_256_GCM}), or OpenSSL fails; the ciphertext
     *                                  may be intact
     */
    public Secret decrypt(Secret key, byte[] ciphertext, byte[] associatedData) {
        checkKey(key);
        Objects.requireNonNull(associatedData, ASSOCIATED_DATA);
        int headerLength = headerLength(ciphertext);
        MemorySegment segment = MemorySegment.ofArray(ciphertext);
        try {
            return XAes256Gcm.decrypt(memory, key, nonceOf(segment, headerLength),
                    associatedData(segment, headerLength, associatedData), segment.asSlice(headerLength));
        } catch (AuthenticationException e) {
            throw authenticationFailed(e);
        }
    }

    /**
     * Verifies and decrypts a ciphertext made by {@link #encrypt(Secret, byte[], MemorySegment)} into the caller's
     * memory.
     * Same as {@link #decryptInto(Secret, byte[], byte[], MemorySegment)} without associated data.
     *
     * @param key        the key the data was encrypted with
     * @param ciphertext a ciphertext in format 3
     * @param plaintext  where the plaintext goes, heap or native, at least {@link #plaintextLength(byte[])} bytes
     * @return the number of bytes written, {@link #plaintextLength(byte[])}
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, or {@code plaintext} is too
     *                                  small, read-only, or overlaps the ciphertext or the associated data
     * @throws DecryptionException      if the ciphertext is malformed, in another format, was encrypted with another
     *                                  key or associated data, or has been changed
     * @throws SafeBuffersException     if AES-256-GCM is not available ({@code Capability.AES_256_GCM}), or OpenSSL
     *                                  fails; the ciphertext may be intact
     */
    public int decryptInto(Secret key, byte[] ciphertext, MemorySegment plaintext) {
        return decryptInto(key, ciphertext, NO_DATA, plaintext);
    }

    /**
     * Verifies and decrypts a ciphertext made by {@link #encrypt(Secret, byte[], MemorySegment, byte[])} into the
     * caller's memory, for plaintext that is not secret, such as documents or records encrypted at rest. Unlike
     * {@link #decrypt(Secret, byte[], byte[])} it uses no guarded memory, so the plaintext's size is not bounded by the
     * locked-memory limit; the key is still read in place, in guarded memory. A heap segment
     * ({@code MemorySegment.ofArray(bytes)}) puts the plaintext on the Java heap: the caller's choice, for data that is
     * not secret.
     *
     * <p>The first {@link #plaintextLength(byte[])} bytes of {@code plaintext} receive the plaintext; the rest is not
     * touched. When the call throws, {@code plaintext} holds nothing of the plaintext: a malformed or foreign
     * ciphertext, a wrong key length, or a destination that is too small, read-only or overlaps an input is refused
     * before anything is written, and when authentication fails, what was decrypted is zeroed before the exception.
     * A heap destination receives the plaintext only once its tag has verified, with no copy and no buffer of its
     * size: the ciphertext is read twice, once to check the tag and once to decrypt into the destination, whose tag
     * is checked again. If the ciphertext changes during the call, that check fails and the destination is zeroed;
     * the caller must not change the ciphertext, nor read the destination, until the call returns. A native
     * destination receives the plaintext directly, in one pass, and until the call returns may hold data that is not
     * yet authentic, so let no other thread read it during the call.
     *
     * @param key            the key the data was encrypted with
     * @param ciphertext     a ciphertext in format 3
     * @param associatedData the associated data given to encrypt; may be empty
     * @param plaintext      where the plaintext goes, heap or native, at least {@link #plaintextLength(byte[])} bytes
     * @return the number of bytes written, {@link #plaintextLength(byte[])}
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes, or {@code plaintext} is too
     *                                  small, read-only, or overlaps the ciphertext or the associated data
     * @throws DecryptionException      if the ciphertext is malformed, in another format, was encrypted with another
     *                                  key or associated data, or has been changed
     * @throws SafeBuffersException     if AES-256-GCM is not available ({@code Capability.AES_256_GCM}), or OpenSSL
     *                                  fails; the ciphertext may be intact
     */
    public int decryptInto(Secret key, byte[] ciphertext, byte[] associatedData, MemorySegment plaintext) {
        checkKey(key);
        Objects.requireNonNull(associatedData, ASSOCIATED_DATA);
        Objects.requireNonNull(plaintext, PLAINTEXT);
        int headerLength = headerLength(ciphertext);
        int length = ciphertext.length - headerLength - TAG_LENGTH;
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
        List<MemorySegment> aad = associatedData(segment, headerLength, associatedData);
        try {
            if (out.isNative()) {
                decryptBody(key, segment, headerLength, aad, out);
            } else {
                // A heap array may be moved by the garbage collector between OpenSSL's chunks, so plaintext that is
                // not yet authentic must never be written to it: decryptNotSecret checks the tag in a first pass,
                // into native memory of its own, decrypts into the array only then, and zeroes it on any failure.
                key.withSegment(k -> {
                    XAes256Gcm.decryptNotSecret(k, nonceOf(segment, headerLength), aad,
                            segment.asSlice(headerLength), out);
                    return null;
                });
            }
            return length;
        } catch (AuthenticationException e) {
            throw authenticationFailed(e);
        }
    }

    /** The nonce in a format 3 ciphertext: the last {@value #NONCE_LENGTH} bytes of its header. */
    private static MemorySegment nonceOf(MemorySegment ciphertext, int headerLength) {
        return ciphertext.asSlice((long) headerLength - NONCE_LENGTH, NONCE_LENGTH);
    }

    /** Decrypts format 3's body into {@code out}, native memory; safe-buffers zeroes it unless the tag verifies. */
    private static void decryptBody(Secret key, MemorySegment ciphertext, int headerLength, List<MemorySegment> aad,
                                    MemorySegment out) {
        key.withSegment(k -> {
            XAes256Gcm.decrypt(k, nonceOf(ciphertext, headerLength), aad,
                    ciphertext.asSlice(headerLength), out);
            return null;
        });
    }

    /**
     * The length of the plaintext in a ciphertext, for sizing the destination of
     * {@link #decryptInto(Secret, byte[], byte[], MemorySegment)}: the ciphertext's length less its header and tag
     * ({@code keyId.length + 42} bytes). It checks the header's form only; whether the ciphertext is authentic is known
     * only when it is decrypted.
     *
     * @param ciphertext a ciphertext in format 3
     * @return the plaintext's length in bytes
     * @throws DecryptionException if the ciphertext is too short, in another format, or its key id is too long
     */
    public static int plaintextLength(byte[] ciphertext) {
        int headerLength = headerLength(ciphertext);
        return ciphertext.length - headerLength - TAG_LENGTH;
    }

    /**
     * The key id in a ciphertext's header, to choose the key to decrypt it with. It is authenticated only when the
     * ciphertext is decrypted: a changed id leads to another key, or none, and then decryption fails. A reader with no
     * key for the id must not decrypt.
     *
     * @param ciphertext a ciphertext in format 3
     * @return a copy of the key id, possibly empty
     * @throws DecryptionException if the ciphertext is too short, in another format, or its key id is too long
     */
    public static byte[] keyId(byte[] ciphertext) {
        int headerLength = headerLength(ciphertext);
        return Arrays.copyOfRange(ciphertext, FIXED_HEADER_LENGTH, headerLength - NONCE_LENGTH);
    }

    /** Checks format 3's header and returns its length: format byte, key id length, key id and nonce. */
    private static int headerLength(byte[] ciphertext) {
        Objects.requireNonNull(ciphertext, "ciphertext");
        if (ciphertext.length < FIXED_HEADER_LENGTH) {
            throw new DecryptionException("Ciphertext is too short: " + ciphertext.length + " bytes");
        }
        byte format = ciphertext[0];
        if (format != FORMAT_3) {
            throw new DecryptionException("Unsupported ciphertext format: " + format);
        }
        int keyIdLength = Byte.toUnsignedInt(ciphertext[1]);
        if (keyIdLength > MAX_KEY_ID_LENGTH) {
            throw new DecryptionException("Key id is longer than " + MAX_KEY_ID_LENGTH + " bytes: " + keyIdLength);
        }
        int headerLength = FIXED_HEADER_LENGTH + keyIdLength + NONCE_LENGTH;
        if (ciphertext.length < headerLength + TAG_LENGTH) {
            throw new DecryptionException("Ciphertext is too short: " + ciphertext.length + " bytes");
        }
        return headerLength;
    }

    private static DecryptionException authenticationFailed(AuthenticationException e) {
        return new DecryptionException("Authentication failed: wrong key or associated data, or the ciphertext was changed", e);
    }

    /** The associated data of format 3: the header first, then the caller's, if any. */
    private static List<MemorySegment> associatedData(MemorySegment ciphertext, int headerLength,
                                                      byte[] associatedData) {
        MemorySegment header = ciphertext.asSlice(0, headerLength);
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
