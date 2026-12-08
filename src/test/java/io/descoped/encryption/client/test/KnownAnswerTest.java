package io.descoped.encryption.client.test;

import io.descoped.encryption.client.EncryptionClient;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Argon2id;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Known answers from independent implementations: format 3 ciphertexts made with XAES-256-GCM written on the JDK's
 * JCE ({@link #xaesSeal}, itself checked against C2SP's vectors), PBKDF2-HMAC-SHA256 keys made with the JCE, Argon2id
 * keys computed by the {@code openssl kdf} command (OpenSSL 3.5), and interoperability with the JCE's XAES-256-GCM in
 * both directions. They pin the bytes of format 3 and of each key derivation: never change these fixtures to make a
 * test pass. The JDK's crypto is used here only to check; the library never uses it.
 */
class KnownAnswerTest {

    private static final HexFormat HEX = HexFormat.of();

    /** The key 00 01 02 ... 1f, with which the JCE wrote the ciphertexts below. */
    private static final byte[] KEY = HEX.parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    /** The fixtures' own text, 52 bytes; their nonce is b0 b1 ... c7. */
    private static final String PLAINTEXT = "written by XAES-256-GCM on the JDK's JCE in format 3";
    private static final String PASSWORD = "correct horse battery staple";
    private static final byte[] SALT = HEX.parseHex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");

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

    @ParameterizedTest
    @CsvSource({
            "dc-2026-12, record-42, 030a64632d323032362d3132b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c74c37504c4483f491fb5356f2f8d9403e8ffc6c7fe2ece924cffde1c91a6d42ed9bf5a567c491a4299a115fb9aac1875e123a400a8f16806bdec8a801913fc53d580a880f",
            "dc-2026-12, '', 030a64632d323032362d3132b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c74c37504c4483f491fb5356f2f8d9403e8ffc6c7fe2ece924cffde1c91a6d42ed9bf5a567c491a4299a115fb9aac1875e123a400ae0cc4fa1fd301dfda7d0a18f91dc13e0",
            "'', record-42, 0300b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c74c37504c4483f491fb5356f2f8d9403e8ffc6c7fe2ece924cffde1c91a6d42ed9bf5a567c491a4299a115fb9aac1875e123a400a548a6b338b52a7920bbf2cab6d544ca8"
    })
    void decryptsKnownFormatThreeCiphertexts(String keyId, String associatedData, String ciphertextHex) {
        byte[] aad = associatedData.getBytes(StandardCharsets.UTF_8);
        byte[] ciphertext = HEX.parseHex(ciphertextHex);
        byte[] expected = PLAINTEXT.getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(keyId.getBytes(StandardCharsets.UTF_8), EncryptionClient.keyId(ciphertext));
        assertEquals(expected.length, EncryptionClient.plaintextLength(ciphertext));
        try (Secret key = memory.fromBytes(KEY.clone());
             Arena arena = Arena.ofConfined()) {
            try (Secret plaintext = client.decrypt(key, ciphertext, aad)) {
                assertArrayEquals(expected, EncryptionClientTest.bytes(plaintext));
            }
            byte[] heap = new byte[expected.length];
            assertEquals(expected.length, client.decryptInto(key, ciphertext, aad, MemorySegment.ofArray(heap)));
            assertArrayEquals(expected, heap);
            MemorySegment out = arena.allocate(expected.length);
            assertEquals(expected.length, client.decryptInto(key, ciphertext, aad, out));
            assertArrayEquals(expected, out.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void decryptsAKnownEmptyPlaintext() {
        byte[] ciphertext = HEX.parseHex("030a64632d323032362d3132b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7"
                + "428c855329f537f94c366e2fdf20c1b8");
        try (Secret key = memory.fromBytes(KEY.clone());
             Secret plaintext = client.decrypt(key, ciphertext)) {
            assertEquals(0, plaintext.length());
        }
    }

    /** The JCE's XAES-256-GCM, which the fixtures and the interoperability tests rest on, gives C2SP's answers. */
    @Test
    void theJcesXaesGivesC2spsVectors() throws Exception {
        byte[] nonce = "ABCDEFGHIJKLMNOPQRSTUVWX".getBytes(StandardCharsets.US_ASCII);
        byte[] plaintext = "XAES-256-GCM".getBytes(StandardCharsets.US_ASCII);
        byte[] ones = new byte[32];
        Arrays.fill(ones, (byte) 1);
        byte[] threes = new byte[32];
        Arrays.fill(threes, (byte) 3);
        assertEquals("ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
                HEX.formatHex(xaesSeal(ones, nonce, plaintext, new byte[0])));
        assertEquals("986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
                HEX.formatHex(xaesSeal(threes, nonce, plaintext,
                        "c2sp.org/XAES-256-GCM".getBytes(StandardCharsets.US_ASCII))));
    }

    @ParameterizedTest
    @CsvSource({
            "correct horse battery staple, 5e15ba4e3e1c2558826aabea1d3fe1688b18909303a416c9578f17066a6bc2ee",
            "pässwörd ✓, da801b0f7db813e2bbb9c98cb7a46ead3ec54ef8a7654339674fb652b542fb72"
    })
    void pbkdf2GivesTheJdksKeys(String password, String keyHex) throws Exception {
        try (Secret secret = memory.fromChars(password.toCharArray());
             Secret key = client.deriveKeyWithPbkdf2(secret, SALT)) {
            assertEquals(keyHex, HEX.formatHex(EncryptionClientTest.bytes(key)));
        }
        // The JDK computes the same key (it encodes the password as UTF-8, as SecretMemory.fromChars does).
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), SALT, EncryptionClient.PBKDF2_ITERATIONS, 256);
        assertEquals(keyHex, HEX.formatHex(
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded()));
    }

    /** {@code openssl kdf -keylen 32 -kdfopt pass:... -kdfopt hexsalt:a0..af -kdfopt iter:T -kdfopt memcost:M -kdfopt lanes:P ARGON2ID}. */
    @ParameterizedTest
    @CsvSource({
            "65536, 3, 4, a5c018c64ca4a709c5efa5b79d9a277befaee6d7fa15d98d82f337c8cfd20be1",
            "19456, 2, 1, 7d66e56edf52b232c967d2af5776633e0a01f76cca1f482feec7042298767d15"
    })
    void argon2idGivesOpenSslsKeys(int memoryKiB, int passes, int lanes, String keyHex) {
        Argon2.assumeAvailable();
        try (Secret password = memory.fromChars(PASSWORD.toCharArray());
             Secret key = client.deriveKey(password, SALT, new Argon2id.Parameters(memoryKiB, passes, lanes))) {
            assertEquals(keyHex, HEX.formatHex(EncryptionClientTest.bytes(key)));
        }
    }

    @Test
    void theJcesXaesDecryptsWhatThisLibraryEncrypts() throws Exception {
        byte[] aad = "record-42".getBytes(StandardCharsets.UTF_8);
        byte[] keyId = "dc-2026-12".getBytes(StandardCharsets.UTF_8);
        for (int length : new int[]{0, 1, 15, 16, 17, 1000, 65_537}) {
            byte[] plaintext = random(length);
            byte[] ciphertext;
            try (Secret key = memory.fromBytes(KEY.clone())) {
                ciphertext = client.encrypt(key, keyId, MemorySegment.ofArray(plaintext), aad);
            }
            int headerLength = 2 + keyId.length + 24;
            byte[] header = Arrays.copyOf(ciphertext, headerLength);
            byte[] nonce = Arrays.copyOfRange(header, headerLength - 24, headerLength);
            assertArrayEquals(plaintext, xaesOpen(KEY, nonce, Arrays.copyOfRange(ciphertext, headerLength,
                    ciphertext.length), concat(header, aad)), "length " + length);
        }
    }

    @Test
    void thisLibraryDecryptsWhatTheJcesXaesEncrypts() throws Exception {
        byte[] aad = "record-42".getBytes(StandardCharsets.UTF_8);
        byte[] keyId = "dc-2026-12".getBytes(StandardCharsets.UTF_8);
        for (int length : new int[]{0, 1, 15, 16, 17, 1000, 65_537}) {
            byte[] plaintext = random(length);
            byte[] header = concat(new byte[]{3, (byte) keyId.length}, keyId, random(24));
            byte[] nonce = Arrays.copyOfRange(header, header.length - 24, header.length);
            byte[] ciphertext = concat(header, xaesSeal(KEY, nonce, plaintext, concat(header, aad)));
            try (Secret key = memory.fromBytes(KEY.clone());
                 Secret decrypted = client.decrypt(key, ciphertext, aad)) {
                assertArrayEquals(plaintext, EncryptionClientTest.bytes(decrypted), "length " + length);
            }
        }
    }

    /**
     * XAES-256-GCM (c2sp.org/XAES-256-GCM) on the JCE, as an independent implementation: the key for the message is
     * derived from the key and the nonce's first 12 bytes with NIST SP 800-108r1's counter-mode KDF on AES-256-CMAC,
     * then AES-256-GCM runs under it with the nonce's last 12 bytes.
     */
    static byte[] xaesSeal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) throws GeneralSecurityException {
        return xaesGcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext);
    }

    static byte[] xaesOpen(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad) throws GeneralSecurityException {
        return xaesGcm(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(ciphertext);
    }

    private static Cipher xaesGcm(int mode, byte[] key, byte[] nonce, byte[] aad) throws GeneralSecurityException {
        Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        byte[] l = aes.doFinal(new byte[16]);
        byte[] k1 = new byte[16];
        for (int i = 0; i < 16; i++) {
            k1[i] = (byte) ((l[i] << 1) | (i < 15 ? (l[i + 1] & 0xff) >>> 7 : 0));
        }
        k1[15] ^= (byte) (((l[0] & 0x80) >>> 7) * 0x87);
        byte[] derived = new byte[32];
        for (int counter = 1; counter <= 2; counter++) {
            byte[] block = new byte[16];
            block[1] = (byte) counter;
            block[2] = 'X';
            System.arraycopy(nonce, 0, block, 4, 12);
            for (int i = 0; i < 16; i++) {
                block[i] ^= k1[i];
            }
            System.arraycopy(aes.doFinal(block), 0, derived, 16 * (counter - 1), 16);
        }
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(mode, new SecretKeySpec(derived, "AES"), new GCMParameterSpec(128, Arrays.copyOfRange(nonce, 12, 24)));
        gcm.updateAAD(aad);
        return gcm;
    }

    private static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            length += part.length;
        }
        byte[] all = new byte[length];
        int at = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, all, at, part.length);
            at += part.length;
        }
        return all;
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }
}
