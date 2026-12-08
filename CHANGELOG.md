# Changelog

<!-- One section per release, newest first, headed `## <version>` exactly (release.yml finds the notes by it and
     stops if the section is missing). It is the GitHub release's notes, so write it for the people who use the
     library, in plain words: a sentence on what the release brings; `### Highlights`, what's new and why it
     matters; `### Upgrading from <last version>`, what they must do or will notice (skip it when nothing changes for
     them); `### Fixes`, the main ones in a line each. Leave out internals (review ids, test names, classes a user
     never sees); the commits and the docs hold the detail. Commit the section before release:prepare, so the tag
     holds it.
     When the repository already has GitHub releases, start with their notes (gh release view <tag>), one section
     each; demote any `##` heading inside them to `###`, since a `##` line ends the section release.yml reads.
     A repository whose release JDK is "any from N" names the JDK in each section; the setup's section for the next
     version leaves it out, with no placeholder (release.yml would copy one into the notes): the pre-release
     pull request adds it. Notes generated from pull request titles are summarised for users, not copied.
     Links are absolute (https://github.com/<org>/<repo>/blob/<branch>/...): the section becomes the release page,
     where a relative link does not resolve. A changelog in another form (Keep a Changelog's `## [x.y.z] - date` and
     compare links) is converted: headings to `## x.y.z`, the date into the section's text, the link references
     dropped.
     From 4.0.0 on, releases are built on the baseline JDK (.java-version) by the Release workflow; 3.0.0 and 3.0.1
     were built on JDK 27. -->

## 4.0.0

- Java 25 baseline: the library needs Java 25 or newer.
- The release is tagged `v4.0.0`: from this release on, tags carry a `v` (earlier releases keep their tags).
- SNAPSHOTs are now published to Descoped's public SNAPSHOT repository, `https://maven.descoped.io/`, from `master`
  only (see the [README](https://github.com/descoped/encryption-util/blob/master/README.md#snapshots)).
- How a release is made: [docs/releasing.md](https://github.com/descoped/encryption-util/blob/master/docs/releasing.md).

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
