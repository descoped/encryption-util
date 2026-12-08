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
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Known answers from independent implementations: format 2 ciphertexts and PBKDF2-HMAC-SHA256 keys made with the
 * JDK's JCE, Argon2id keys computed by the {@code openssl kdf} command (OpenSSL 3.5), and AES-GCM interoperability with
 * the JDK in both directions. They pin the bytes of format 2 and of each key derivation: never change these fixtures to
 * make a test pass. The JDK's crypto is used here only to check; the library never uses it.
 */
class KnownAnswerTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final int HEADER_LENGTH = 13;

    /** The key 00 01 02 ... 1f, with which the JCE wrote the ciphertexts below. */
    private static final byte[] KEY = HEX.parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    private static final String PLAINTEXT = "written by encryption-util 3.x in format 2"; // the fixtures' own text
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
            "'', 02fd68025f5273cda6dc0d30ec36f73f99c885e3b94f7213e0be6c3e97512e8dbfad15b82a6340365883f7361f1c4e637d4a3035afd5d62b9725f30de798beee03699c4d3e116d",
            "record-42, 027d02248dc774c31c1c5d85a75b0f6d7ea118444cea090db32f6927ca74e325e4a56148a65d1ba961a2659bc18052a960dfcd1fb8aa8edb14c881a7afad7180bc7d0e9ea91ed9"
    })
    void decryptsKnownFormatTwoCiphertexts(String associatedData, String ciphertextHex) {
        byte[] aad = associatedData.getBytes(StandardCharsets.UTF_8);
        try (Secret key = memory.fromBytes(KEY.clone());
             Secret plaintext = client.decrypt(key, HEX.parseHex(ciphertextHex), aad)) {
            assertEquals(PLAINTEXT, new String(EncryptionClientTest.bytes(plaintext), StandardCharsets.UTF_8));
        }
    }

    @ParameterizedTest
    @CsvSource({
            "'', 02fd68025f5273cda6dc0d30ec36f73f99c885e3b94f7213e0be6c3e97512e8dbfad15b82a6340365883f7361f1c4e637d4a3035afd5d62b9725f30de798beee03699c4d3e116d",
            "record-42, 027d02248dc774c31c1c5d85a75b0f6d7ea118444cea090db32f6927ca74e325e4a56148a65d1ba961a2659bc18052a960dfcd1fb8aa8edb14c881a7afad7180bc7d0e9ea91ed9"
    })
    void decryptsKnownFormatTwoCiphertextsIntoHeapAndNativeMemory(String associatedData, String ciphertextHex) {
        byte[] aad = associatedData.getBytes(StandardCharsets.UTF_8);
        byte[] ciphertext = HEX.parseHex(ciphertextHex);
        byte[] expected = PLAINTEXT.getBytes(StandardCharsets.UTF_8);
        try (Secret key = memory.fromBytes(KEY.clone());
             Arena arena = Arena.ofConfined()) {
            assertEquals(expected.length, EncryptionClient.plaintextLength(ciphertext));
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
        try (Secret key = memory.fromBytes(KEY.clone());
             Secret plaintext = client.decrypt(key,
                     HEX.parseHex("02056119d6d63365bfdabd5318d4e77bb8cf72fee231bcef7fa23ea714"))) {
            assertEquals(0, plaintext.length());
        }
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
    void theJdkDecryptsWhatThisLibraryEncrypts() throws Exception {
        byte[] aad = "record-42".getBytes(StandardCharsets.UTF_8);
        for (int length : new int[]{0, 1, 15, 16, 17, 1000, 65_537}) {
            byte[] plaintext = random(length);
            byte[] ciphertext;
            try (Secret key = memory.fromBytes(KEY.clone())) {
                ciphertext = client.encrypt(key, MemorySegment.ofArray(plaintext), aad);
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(KEY, "AES"),
                    new GCMParameterSpec(128, ciphertext, 1, 12));
            cipher.updateAAD(ciphertext, 0, HEADER_LENGTH);
            cipher.updateAAD(aad);
            assertArrayEquals(plaintext, cipher.doFinal(ciphertext, HEADER_LENGTH, ciphertext.length - HEADER_LENGTH),
                    "length " + length);
        }
    }

    @Test
    void thisLibraryDecryptsWhatTheJdkEncrypts() throws Exception {
        byte[] aad = "record-42".getBytes(StandardCharsets.UTF_8);
        for (int length : new int[]{0, 1, 15, 16, 17, 1000, 65_537}) {
            byte[] plaintext = random(length);
            byte[] header = new byte[HEADER_LENGTH];
            header[0] = 2;
            System.arraycopy(random(12), 0, header, 1, 12);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"), new GCMParameterSpec(128, header, 1, 12));
            cipher.updateAAD(header);
            cipher.updateAAD(aad);
            byte[] body = cipher.doFinal(plaintext);
            byte[] ciphertext = new byte[HEADER_LENGTH + body.length];
            System.arraycopy(header, 0, ciphertext, 0, HEADER_LENGTH);
            System.arraycopy(body, 0, ciphertext, HEADER_LENGTH, body.length);
            try (Secret key = memory.fromBytes(KEY.clone());
                 Secret decrypted = client.decrypt(key, ciphertext, aad)) {
                assertArrayEquals(plaintext, EncryptionClientTest.bytes(decrypted), "length " + length);
            }
        }
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }
}
