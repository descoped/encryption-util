# Encryption Util

![Build Status](https://img.shields.io/github/actions/workflow/status/descoped/encryption-util/ci.yml?branch=master)
![Latest Tag](https://img.shields.io/github/v/tag/descoped/encryption-util)
[![Maven Central](https://img.shields.io/maven-metadata/v?metadataUrl=https%3A%2F%2Frepo1.maven.org%2Fmaven2%2Fio%2Fdescoped%2Fencryption%2Fencryption-util%2Fmaven-metadata.xml&label=maven%20central)](https://central.sonatype.com/artifact/io.descoped.encryption/encryption-util)
![Renovate](https://img.shields.io/badge/renovate-enabled-brightgreen.svg)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=descoped_encryption-util&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=descoped_encryption-util)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=descoped_encryption-util&metric=coverage)](https://sonarcloud.io/summary/new_code?id=descoped_encryption-util)

Authenticated encryption for Java with **XAES-256-GCM** (AES-256-GCM with a 192-bit nonce, 128-bit tag), and key
derivation from a password with **Argon2id** (or PBKDF2-HMAC-SHA256 where FIPS 140 requires it), with **every key,
password and plaintext kept off the Java heap**. Keys and plaintexts live in guarded native memory from
[safe-buffers](https://github.com/descoped/safe-buffers-project), locked, out of core dumps and wiped when closed, and
the cryptography runs in OpenSSL 3 on that memory in place, through Java's Foreign Function & Memory API. No key or
plaintext is ever copied into a Java array, so none ends up in a heap dump.

- Java 25 or newer; Linux or macOS on x86_64 or aarch64, with OpenSSL 3 (3.2 or later for Argon2id).
- A named JPMS module, `io.descoped.encryption.util`, that also works on the class path. Its one dependency is
  safe-buffers.
- Null-marked with JSpecify, so Kotlin sees non-null types; JSpecify is needed only to compile the library, not to
  use it.
- Every encryption uses a fresh random 192-bit nonce from OpenSSL's generator, never the caller's, so one key can
  safely encrypt about 2<sup>80</sup> messages. Each ciphertext records its format, its key's id and its nonce.
- A key id in each ciphertext lets you rotate keys: write with the newest, read with whichever key the id names.
- Optional associated data binds a ciphertext to its context, such as a record id or a tenant.
- Decryption returns no plaintext unless the whole ciphertext is authentic: a wrong key, wrong associated data or a
  changed byte fails with `DecryptionException`, and what was decrypted is wiped.
- Immutable and thread-safe; this library logs nothing. safe-buffers logs one line, at INFO through
  `System.Logger`, the first time OpenSSL is used: what the platform's OpenSSL can do. It holds no key or data.

```xml
<dependency>
    <groupId>io.descoped.encryption</groupId>
    <artifactId>encryption-util</artifactId>
    <version>4.0.0</version>
</dependency>
```

4.0.0 is not compatible with 3.x (see [Upgrading from 3.x](#upgrading-from-3x)).

```java
module my.app {
    requires io.descoped.encryption.util;
}
```

safe-buffers makes the native calls, so the JVM grants it native access, and no other module needs it:

```sh
java --enable-native-access=io.descoped.safe --module-path ... --module my.app/my.app.Main   # module path
java --enable-native-access=ALL-UNNAMED --class-path ... my.app.Main                         # class path
```

Guarded memory locks its pages, so the process needs a locked-memory limit (`ulimit -l`) large enough for its
secrets; safe-buffers' [usage guide](https://github.com/descoped/safe-buffers-project/blob/main/docs/usage.md) has the
platform details (OpenSSL, `memfd_secret`, containers, seccomp).

Releases need nothing but the dependency: Maven Central is Maven's default repository. What changed in each release:
[CHANGELOG.md](CHANGELOG.md).

## Usage

Everything secret is a `Secret` in a `SecretMemory`, which the application creates once and closes last. Close each
`Secret` when it is no longer needed; closing wipes it.

### With a random key (preferred)

```java
try (SecretMemory memory = SecretMemory.create(Map.of())) {
    EncryptionClient client = new EncryptionClient(memory);

    try (Secret key = client.generateKey()) {                   // 32 random bytes, straight into guarded memory
        byte[] ciphertext = client.encrypt(key, keyId, plaintext);  // plaintext: a Secret, or a MemorySegment
        try (Secret decrypted = client.decrypt(key, ciphertext)) {
            decrypted.withSegment(segment -> ...);              // read in place, never copied to the heap
        }
    }
}
```

A key you already hold, for example from a KMS or a mounted secret file, goes into guarded memory with
`memory.read(channel, 32)` (straight from the file or channel) or `memory.fromBytes(bytes)` (copies and wipes your
array). It must be 32 bytes.

`keyId` names the key, at most 64 bytes, for example `"orders-2026-12".getBytes(UTF_8)` or the secret's version in
your secrets manager. It is stored in the ciphertext, authenticated, and it is not secret. Give an empty array if you
only ever have one key.

### Rotating keys

Write with the newest key and its id; to read, look the key up by the ciphertext's id:

```java
byte[] id = EncryptionClient.keyId(ciphertext);             // the id it was written with
Secret key = keys.get(...id...);                            // your keyring: never guess a key for an unknown id
try (Secret decrypted = client.decrypt(key, ciphertext)) { ... }
```

encryption-util holds no keys; where they live and which one writes is your design. A reader that has no key for an
id must refuse, without trying others. A changed id only leads to another key, or none, and decryption fails.

### Data that is not secret

Plaintext that is not secret, such as documents or records you encrypt at rest, can be given as a heap segment:
`client.encrypt(key, keyId, MemorySegment.ofArray(bytes))`. It is read where it is. `decryptInto` decrypts such a
ciphertext into memory you give, a heap array or native memory, and uses no guarded memory, so a large plaintext is not
bounded by the locked-memory limit. The key stays a `Secret`:

```java
byte[] document = new byte[EncryptionClient.plaintextLength(ciphertext)];   // the ciphertext's length less its header and tag
client.decryptInto(key, ciphertext, recordId, MemorySegment.ofArray(document));
```

When it throws, the destination holds nothing of the plaintext: a malformed ciphertext, or a destination that is too
small or overlaps the ciphertext or the associated data, is refused before anything is written, and when
authentication fails, what was decrypted is zeroed. A heap array receives the plaintext only once its tag has verified,
with no extra buffer of its size: the ciphertext is read twice, once to check the tag and once to decrypt into the
array, which is zeroed if anything fails. So don't change the ciphertext, or read the array, until the call
returns. Native memory receives the plaintext directly, in one pass, so no other thread should read it during the
call. Use `decrypt`, which returns a `Secret`, for plaintext
that is itself a secret.

### With a password

```java
byte[] salt = client.generateSalt();                       // 16 random bytes; store it with the data, it is not secret
try (Secret password = memory.fromChars(chars);            // UTF-8 into guarded memory; chars is wiped
     Secret key = client.deriveKey(password, salt)) {      // Argon2id: 64 MiB, 3 passes, 4 lanes (RFC 9106)
    ...
}
```

The same password, salt and cost always give the same key; a salt must be at least 16 bytes. Derivation is
deliberately slow and memory-hard, so derive a key once and reuse it rather than deriving it per message.
`deriveKey(password, salt, new Argon2id.Parameters(memoryKiB, passes, lanes))` takes another cost, at least OWASP's
minimum (19 MiB, 2 passes); store the cost with the salt. Argon2id needs OpenSSL 3.2 or later, and is not available
under OpenSSL's FIPS provider alone; there, use PBKDF2.

`deriveKeyWithPbkdf2(password, salt)` derives with PBKDF2-HMAC-SHA256 at 600,000 iterations (OWASP), for platforms
that must use a FIPS 140 approved function. Prefer Argon2id: it makes guessing passwords far more expensive.

### Associated data

Associated data is authenticated but not encrypted, and it is not stored in the ciphertext. Decryption must be given
the same bytes. Use it to stop a ciphertext from being copied to another record unnoticed:

```java
byte[] recordId = "customer/42".getBytes(StandardCharsets.UTF_8);
byte[] ciphertext = client.encrypt(key, keyId, plaintext, recordId);
Secret decrypted = client.decrypt(key, ciphertext, recordId);   // DecryptionException with any other record id
```

### Errors

| Exception | When |
|---|---|
| `DecryptionException` | The ciphertext is malformed, too short, in an unknown format or with a key id over 64 bytes; or it was encrypted with another key or associated data; or it was changed (`decrypt`, `decryptInto`, `plaintextLength`, `keyId`). No plaintext is returned or left anywhere. |
| `EncryptionException` | OpenSSL cannot encrypt. |
| `IllegalArgumentException` | The key is not 32 bytes; the key id is over 64 bytes; the password is empty; the salt is shorter than 16 bytes; the PBKDF2 iteration count is below 600,000 or the Argon2id cost below OWASP's minimum; the plaintext is too large for one ciphertext (about 2 GiB); or `decryptInto`'s destination is too small, read-only, or overlaps the ciphertext or the associated data. |
| `SafeBuffersException` | OpenSSL 3 is not found or lacks the algorithm (Argon2id needs 3.2; the message names the capability and why), or guarded memory cannot be set up or is exhausted (`SecretMemory.create`, and any call that makes a `Secret`: `generateKey`, `deriveKey`, `deriveKeyWithPbkdf2`, `decrypt`; also `generateSalt`). It says nothing about the ciphertext. |
| `NullPointerException` | Any argument is `null`. |

Messages never contain keys, passwords or plaintext.

To fail at startup rather than at the first request, require what you use from safe-buffers' `Capability` once, when
the application starts: it proves each algorithm with a self-test on the platform's OpenSSL and throws a
`SafeBuffersException` with the reason.

```java
import io.descoped.safe.crypto.Capability;

Capability.require(Capability.RANDOM, Capability.AES_256_GCM, Capability.ARGON2ID);   // or PBKDF2
```

## Ciphertext format

Format 3:

| Offset | Length | Content |
|---|---|---|
| 0 | 1 | Format: `0x03` |
| 1 | 1 | Key id length `k`, 0 to 64 |
| 2 | k | Key id |
| 2 + k | 24 | Random nonce |
| 26 + k | n | Encrypted data (same length as the plaintext) |
| 26 + k + n | 16 | GCM authentication tag |

A ciphertext is the plaintext length plus 42 bytes plus the key id. The cipher is
[XAES-256-GCM](https://c2sp.org/XAES-256-GCM): a key for each message is derived from the key and the nonce's first
12 bytes (NIST SP 800-108r1, AES-256-CMAC), and AES-256-GCM encrypts under it with the nonce's last 12 bytes. The GCM
associated data is the header (everything before the encrypted data) followed by the caller's associated data, so
changing the format byte, the key id or the nonce fails authentication. Any other format byte is refused.

**Key usage limit:** with random 192-bit nonces, one key can encrypt about 2<sup>80</sup> messages before a repeated
nonce becomes a risk (C2SP), where AES-256-GCM's 96-bit nonces allow 2<sup>32</sup> (NIST SP 800-38D). Rotate keys
for other reasons, such as a key that may have leaked, with the key id.

## Upgrading from 3.x

4.0.0 is a breaking release; applications change their code, and data whose key no longer derives is encrypted again.

| 3.x | 4.0.0 |
|---|---|
| Java 17 | Java 25, Linux or macOS, OpenSSL 3; `--enable-native-access=io.descoped.safe` |
| No dependencies, the JDK's JCE | safe-buffers; OpenSSL through the Foreign Function & Memory API |
| `new EncryptionClient(Algorithm.AES128 / AES256)` | `new EncryptionClient(SecretMemory)`; AES-256 only, `Algorithm` is gone |
| `SecretKey` keys; `importKey(byte[])` | `Secret` keys; `memory.fromBytes(bytes)` or `memory.read(channel, 32)` |
| `encrypt(SecretKey, byte[] plaintext[, aad])` | `encrypt(Secret, byte[] keyId, Secret or MemorySegment plaintext[, aad])` |
| `decrypt(...)` returns `byte[]` | `decrypt(...)` returns a `Secret`; `decryptInto(..., MemorySegment)` writes data that is not secret into your array or memory |
| `deriveKey(char[], salt)`: PBKDF2, 600,000 iterations | `deriveKey(Secret, salt)`: Argon2id; PBKDF2 is `deriveKeyWithPbkdf2(Secret, salt)` |
| `LEGACY_PBKDF2_ITERATIONS` (65,536) accepted | At least 600,000 iterations |
| AES-256-GCM; reads format 1 (2.x) and format 2 | XAES-256-GCM with a key id; reads and writes format 3 only |

No ciphertext carries over: 4.0.0 reads format 3 only. Decrypt your data with 3.0.1 and encrypt it again with 4.0.0
before switching. Keys do carry over: a 32-byte key works as it is, and `deriveKeyWithPbkdf2` gives the key 3.x's
`deriveKey` gave for the same password and salt (600,000 iterations, a salt of 16 bytes or more).

## Snapshots

SNAPSHOTs, for development across repositories, are on `https://maven.descoped.io/`: `X.Y.Z-SNAPSHOT`, from `master`
only. Builds older than the newest are deleted after 14 days, so depend on `X.Y.Z-SNAPSHOT`, never on a timestamped
build. To use one, put the
`<repository>` element below in your POM's `<repositories>`, or the whole profile in your `~/.m2/settings.xml`:

```xml
<profiles>
    <profile>
        <id>descoped-snapshots-public</id>
        <repositories>
            <repository>
                <id>descoped-snapshots-public</id>
                <url>https://maven.descoped.io/</url>
                <releases>
                    <enabled>false</enabled>
                </releases>
            </repository>
        </repositories>
    </profile>
</profiles>
<!-- activeProfiles, not activeByDefault: activeByDefault turns off whenever another profile is activated with -P. -->
<activeProfiles>
    <activeProfile>descoped-snapshots-public</activeProfile>
</activeProfiles>
```

Never give it the id `descoped-snapshots`: in CI that server holds the publishing token.

## Building

Build with JDK 25 or newer, on Linux or macOS with OpenSSL 3 (`brew install openssl@3` on macOS); the Argon2id tests
need OpenSSL 3.2 or later and are skipped, and reported as skipped, without it (with `ENCRYPTION_UTIL_REQUIRE_ARGON2`
set, as in CI, they fail instead). `./mvnw` (the Maven Wrapper) downloads the pinned Maven, 3.10.2, and checks its
SHA-256; a Maven of your own works too if it is 3.9.0 or newer (not Maven 4 yet).

Builds are reproducible: the jars from a release tag are byte for byte the ones on Maven Central. Build with the
release's JDK, from 4.0.0 on the exact one in the summary of the GitHub `Release` run (the jar's manifest has only the
major version, `Build-Jdk-Spec`), from an LF checkout (`.gitattributes` enforces it):
`git checkout <tag> && ./mvnw -P central package -DskipTests`, then compare `target/*.jar` (main, sources and
javadoc) with the same files on repo1.maven.org, byte for byte (`cmp`) or by the `.sha1` next to each.
The `.asc` signatures are not reproducible; check them with `gpg --verify` instead.

```sh
./mvnw verify                 # compile with -Xlint:all -Werror, tests (JUnit 6), the heap-canary tests
./mvnw verify javadoc:javadoc # plus Javadoc with doclint; warnings fail the build
src/it/consumer/run.sh        # after package: a separate named module uses the jar, on the module and class path
./mvnw verify -P coverage     # JaCoCo report in target/site/jacoco
```

How a release is made: [docs/releasing.md](docs/releasing.md); what changed: [CHANGELOG.md](CHANGELOG.md).

Licensed under the [Apache License, Version 2.0](LICENSE).
