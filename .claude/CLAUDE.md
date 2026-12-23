# CLAUDE.md

Guidance for Claude Code in this repository.

## What this is

`io.descoped.encryption:encryption-util`, JPMS module `io.descoped.encryption.util`: authenticated encryption with
XAES-256-GCM and key derivation from a password with Argon2id (or PBKDF2-HMAC-SHA256), for Java services, with every
key, password and plaintext off the Java heap. Owned by Descoped. It is the specific support Descoped's services need,
built on [safe-buffers](https://github.com/descoped/safe-buffers-project) (guarded memory and the cryptography through
OpenSSL 3): this library holds the ciphertext format and the parameter policy, safe-buffers the primitives. A
primitive another library could use belongs in safe-buffers, not here. One public class does the work
(`EncryptionClient`), with two exceptions. `README.md` is the user documentation and must stay true when behaviour
changes, including the ciphertext format table.

## Invariants (never violate)

- **Java 25 baseline** (`java.version` 25 in the POM, the same number in `.java-version`): every class file is Java 25
  whatever JDK builds it. CI builds and tests on that JDK (`ci.yml`, set up from `.java-version`), with the
  runner's OpenSSL 3.5, where the Argon2id tests must run. Change the baseline in both files together. Nothing above
  Java 25 in main or test code, and no preview features.
- **JPMS first.** Exported: `io.descoped.encryption.client` only; `requires transitive io.descoped.safe`, because
  `Secret` and `SecretMemory` are in the API. Users never need `opens`. This module makes no restricted call: users
  grant native access to `io.descoped.safe` only.
- **One runtime dependency: safe-buffers.** No other. Adding one is the owner's decision. JSpecify is compile-only, for
  Kotlin: `<optional>true</optional>` and `requires static org.jspecify`, never transitive, so users need no JSpecify
  jar. The API is `@NullMarked` (`package-info.java`); a parameter or return value that may be null is `@Nullable`.
- **No legacy code.** Only the current format and current parameters. Users adapt to a breaking change; the library
  carries no compatibility path for older formats, iteration counts or salt lengths.
- **Always the latest stable version** of every library, plugin and action. Pre-releases only on request. Old and
  outdated code and configuration is removed, not carried along.
- **Off the heap.** A key, password or plaintext is never in a Java array, `String` or heap buffer inside the
  library: keys, passwords and decrypted plaintexts are `Secret`s, and the cryptography is safe-buffers' (OpenSSL),
  reading segments in place. Never the JDK's JCE (`Cipher`, `Mac`, `SecretKeyFactory`, `SecureRandom`) for secret
  material: it copies through heap arrays. Only the ciphertext, the salt and the associated data, which are not
  secret, are `byte[]`. A plaintext the caller gives as a heap segment, to `encrypt` or as `decryptInto`'s
  destination (for data that is not secret), is the caller's choice; `decrypt` always returns a `Secret`.
- **Cryptography.**
  - XAES-256-GCM only (C2SP; safe-buffers' `XAes256Gcm`), with a 128-bit tag, and a fresh 192-bit nonce from
    `XAes256Gcm.nonce()` (OpenSSL's generator) on every encryption. Never a caller-supplied nonce, a counter, or a
    reused nonce.
  - Format 3: `0x03 | k | key id (0 to 64 bytes) | nonce (24)`, then the data and the tag. The whole header is the
    first associated data, so the format byte, the key id and the nonce cannot be changed unnoticed. Any other format
    byte is refused. The key id is the caller's, opaque and not secret; the library holds no keys.
  - `KnownAnswerTest` pins format 3's bytes and each key derivation against independent implementations
    (XAES-256-GCM on the JDK's JCE, itself checked against C2SP's vectors; the JDK's PBKDF2; `openssl kdf`). Never
    change its fixtures to make a test pass.
  - A new format gets a new format byte. Existing formats are never changed.
  - Argon2id by default (`ARGON2ID_PARAMETERS`, RFC 9106's recommended cost); PBKDF2-HMAC-SHA256 at the OWASP
    iteration count (`PBKDF2_ITERATIONS`) at the least. Salts must be at least 16 bytes.
  - Nothing is returned from a failed decryption. A key, password or plaintext never appears in an exception
    message. This library logs nothing; safe-buffers' one capability line at INFO, which holds no key or data, is
    the only log line a user sees.
  - The caller's arrays are never modified.
- **Publishing.** Releases only on the owner's word ("release X.Y.Z" approves every step), to Maven Central, by the
  `Release` workflow; SNAPSHOTs only from CI to maven.descoped.io, from `master` only. Never add
  `<distributionManagement>`, and no AWS account ID or CodeArtifact endpoint in any public file (POM, workflow,
  deployed POM, CI log). How: [releasing](../docs/releasing.md). Tags are `v<version>` from `v4.0.0` on; `3.0.1` and
  earlier keep their bare tags.

## Testing

- Unit tests (JUnit 6) are a module of their own, `io.descoped.encryption.util.test` (`src/test/java/module-info.java`),
  in package `io.descoped.encryption.client.test`. It requires the library, so surefire and IntelliJ run the tests on
  the module path and they reach only the exported API. It is `open` for JUnit only. Never put tests in the library's
  package (a split package): IntelliJ then runs them inside the library module, where `org.junit.jupiter.api` is not
  resolved. The tests write the ciphertext layout out as their own constants and do not read the library's.
- Surefire runs with `--enable-native-access=io.descoped.safe`. OpenSSL 3 is needed (Homebrew `openssl@3` on macOS).
  The Argon2id tests need OpenSSL 3.2, and not OpenSSL's FIPS provider alone: without it they are skipped (reported
  as skipped) after checking the refusal; with `ENCRYPTION_UTIL_REQUIRE_ARGON2` set (CI, and a release's
  `release:prepare`) they must run.
- **The canary gate.** Every public path that touches a key, a password or a plaintext has a case in `HeapCanaryTest`:
  a child JVM (`CanarySubject`) handles a random canary only through that path and dumps its heap, which must hold no
  copy of it (safe-buffers-test-support's `HeapCanary`). A new path is not done until its canary case passes.

## Maven Wrapper

- `./mvnw` pins Maven (`.mvn/wrapper/maven-wrapper.properties`, type `only-script`, so no jar in the repository) and
  checks the download against `distributionSha256Sum`. CI runs `./mvnw`. When Maven is bumped, by Renovate or by hand,
  set `distributionSha256Sum` to the SHA-256 of the new `apache-maven-<version>-bin.zip`, after checking that zip
  against the `.sha512` Maven publishes next to it. A stale checksum fails the build, it never skips the check.
- On Renovate's pull requests the `Wrapper checksum` workflow (`wrapper-checksum.yml`) does this: it checks the zip
  against Apache's `.sha512`, commits the SHA-256 to Renovate's branch and runs CI on that commit with
  `workflow_dispatch`, which is then the gate; the `pull_request` run on Renovate's own commit fails, as expected.
  When Renovate set the checksum itself, the job commits nothing and the `pull_request` run is the gate. Renovate
  ignores the commit's author (`gitIgnoredAuthors` in `renovate.json`), so it still rebases the branch. A bump by
  hand still needs the checksum set by hand.

## Commands

```sh
./mvnw verify                    # compile with -Xlint:all -Werror, tests on the module path (JUnit 6)
./mvnw verify javadoc:javadoc    # plus Javadoc with doclint, warnings fail the build
src/it/consumer/run.sh           # after package: a separate named module uses the jar, module path and class path
./mvnw verify -P coverage        # JaCoCo report in target/site/jacoco
gh workflow run ci.yml --ref <branch>  # build and test a branch; only on master does it publish the SNAPSHOT
```
