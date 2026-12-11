# Changelog

<!-- One section per release, newest first, headed `## <version>` exactly (release.yml finds the notes by it and
     stops if the section is missing). It is the GitHub release's notes, so write it for the people who use the
     library, in plain words: a sentence on what the release brings; `### Highlights`, what's new and why it
     matters; `### Upgrading from <last version>`, what they must do or will notice (skip it when nothing changes for
     them); `### Fixes`, the main ones in a line each. Leave out internals (review ids, test names, classes a user
     never sees); the commits and the docs hold the detail. No `##` heading inside a section: it ends the section
     release.yml reads. Links are absolute (https://github.com/descoped/encryption-util/blob/master/...): the section
     becomes the release page, where a relative link does not resolve. Commit the section before release:prepare,
     so the tag holds it.
     From 4.0.0 on, releases are built on the baseline JDK (.java-version) by the Release workflow, which records
     the exact JDK in its run summary; 3.0.0 and 3.0.1 were built on JDK 27. -->

## 4.0.1

Built on safe-buffers 0.3.0 (was 0.1.0). Nothing changes in this library's API or its ciphertexts; what you may
notice comes from safe-buffers.

### Upgrading from 4.0.0

- The first call that uses OpenSSL in a process proves what the platform's OpenSSL can do with a self-test of each
  algorithm, about 0.1 s once, and logs the result in one line at INFO through `System.Logger` (no key or data). An
  algorithm OpenSSL lacks is refused before the operation starts, with a `SafeBuffersException` that names it and
  why.
- To fail at startup instead of at the first request:
  `Capability.require(Capability.RANDOM, Capability.AES_256_GCM, Capability.ARGON2ID)` (or `PBKDF2`); see
  [Errors](https://github.com/descoped/encryption-util/blob/master/README.md#errors).
- Under OpenSSL's FIPS provider alone, Argon2id is not available; `deriveKeyWithPbkdf2` is.
- safe-buffers 0.2.0 and 0.3.0 also add ML-DSA and ECDSA on P-384 signing and post-quantum TLS, which this library
  does not use; their [release notes](https://github.com/descoped/safe-buffers-project/releases) list what changed
  for code that uses safe-buffers directly.

## 4.0.0

Keys, passwords and plaintexts never touch the Java heap: they live in guarded native memory, and OpenSSL encrypts and
derives on that memory in place. A breaking release: Java 25, a new API on `Secret`, a new ciphertext format with
XAES-256-GCM and a key id, and Argon2id for passwords.

### Highlights

- **Off the heap.** Keys, passwords and decrypted plaintexts are `Secret`s in [safe-buffers](https://github.com/descoped/safe-buffers-project)'
  guarded memory: locked, out of core dumps, wiped when closed. XAES-256-GCM, Argon2id and PBKDF2 run in OpenSSL 3
  through the Foreign Function & Memory API, reading that memory where it is, so no heap dump holds a key or a
  plaintext. Tests take a heap dump after each operation and search it for the secret.
- **Argon2id** (RFC 9106, OWASP's first choice) derives keys from passwords: 64 MiB, 3 passes, 4 lanes by default.
  PBKDF2-HMAC-SHA256 at 600,000 iterations stays for FIPS 140 platforms, as `deriveKeyWithPbkdf2`.
- **XAES-256-GCM** ([C2SP](https://c2sp.org/XAES-256-GCM)): AES-256-GCM with a random 192-bit nonce, made by
  OpenSSL's generator for every encryption, never by the caller. One key can safely encrypt about 2^80 messages, where
  AES-GCM's 96-bit nonces allowed 2^32.
- **Key rotation.** Each ciphertext carries a key id, authenticated, which you choose when you encrypt and read with
  `keyId(ciphertext)`: write with the newest key, read with the key the id names.
- **Data that is not secret** decrypts into your own memory with `decryptInto`, a heap array or native memory, sized
  by `plaintextLength`. It uses no guarded memory, so a large document is not bounded by the locked-memory limit,
  and a heap array is decrypted into directly, once its tag has verified, so a document of N bytes needs N more; the
  key stays a `Secret`. `decrypt` still returns a `Secret`, for plaintext that is itself a secret.
- **Format 3 only**: format byte, key id, 24-byte nonce, data and tag; the whole header is authenticated.
- **Kotlin**: the API is null-marked with [JSpecify](https://jspecify.dev), so Kotlin sees non-null types. JSpecify
  is needed only to compile the library; you need no JSpecify jar.

### Upgrading from 3.0.1

- Java 25 or newer, on Linux or macOS with OpenSSL 3 (3.2 or later for Argon2id), and
  `--enable-native-access=io.descoped.safe` (or `ALL-UNNAMED` on the class path).
- `new EncryptionClient(SecretMemory)` replaces `new EncryptionClient(Algorithm)`; `Algorithm` is gone.
- Keys, passwords and decrypted plaintexts are `Secret`s: `SecretKey`, `char[]` passwords, `importKey` and `byte[]`
  plaintexts are gone. Plaintext is a `Secret`, or a `MemorySegment` for data that is not secret.
- `deriveKey` is Argon2id; the 3.x derivation (PBKDF2, 600,000 iterations) is `deriveKeyWithPbkdf2`, with the same
  key for the same password and salt. `LEGACY_PBKDF2_ITERATIONS` is gone.
- `encrypt` takes the key's id: `encrypt(key, keyId, plaintext[, aad])`, with an empty id if you have one key.
- Errors: `DecryptionException` means the ciphertext is not authentic or not in format 3. A problem of the platform,
  OpenSSL missing or guarded memory exhausted, is a `SafeBuffersException`, from any call that makes a `Secret`.
- No 3.x ciphertext is read: formats 1 and 2 are gone. Decrypt your data with 3.0.1 and encrypt it again with
  4.0.0. Keys carry over: a 32-byte key as it is, and a key from `deriveKeyWithPbkdf2`.
- See [Upgrading from 3.x](https://github.com/descoped/encryption-util/blob/master/README.md#upgrading-from-3x).

### Also in this release

- Released from CI by the `Release` workflow, tagged `v4.0.0`: tags carry a `v` from this release on (earlier
  releases keep theirs).
- SNAPSHOTs are published to `https://maven.descoped.io/` from `master` only
  (see the [README](https://github.com/descoped/encryption-util/blob/master/README.md#snapshots)).

## 3.0.1

No change to the library's code or behaviour from 3.0.0.

- The first reproducible release: a build of the tag `3.0.1` on JDK 27 from an LF checkout gives the jars on Maven
  Central byte for byte (`project.build.outputTimestamp`, `.gitattributes`).
- The build uses the Maven Wrapper (`./mvnw`), which pins Maven and checks its SHA-256.
- The tests run as a JPMS module of their own, as an application module would use the library.

Built on JDK 27 (`Build-Jdk-Spec: 27`).

## 3.0.0

A breaking release: see [Migrating from 2.x](https://github.com/descoped/encryption-util/blob/master/README.md#migrating-from-2x).
Data encrypted by 2.0.0 and 2.0.1 stays readable.

- Java 17 baseline, and a JPMS module, `io.descoped.encryption.util`, that exports only `io.descoped.encryption.client`.
- No runtime dependencies (slf4j is gone) and no logging: failures are exceptions only.
- Ciphertext format 2: AES-GCM with a fresh 96-bit nonce from `SecureRandom` on every encryption, the header
  authenticated as associated data, and optional associated data of the caller's own.
- Keys are `SecretKey`s: `encrypt(SecretKey, byte[])` and `decrypt(SecretKey, byte[])`, with `importKey(byte[])` for
  raw bytes. `generateNonce()` and `generateIV()` are removed.
- PBKDF2-HMAC-SHA256 at 600,000 iterations (OWASP) with salts of at least 16 bytes: a key derived from the same password
  and salt differs from 2.x's; `LEGACY_PBKDF2_ITERATIONS` re-derives a 2.x key.
- Empty plaintext is allowed.
- Published through the Central Portal.

Built on JDK 27 (`Build-Jdk-Spec: 27`).
