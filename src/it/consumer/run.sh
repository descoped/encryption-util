#!/usr/bin/env bash
# JPMS consumer smoke test: compiles a small named module against the built library jar and safe-buffers, and runs it
# on the module path and on the class path, with native access for safe-buffers only. Run after `./mvnw package`.
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
it="$root/src/it/consumer"
out="$root/target/it-consumer"
cd "$root"

release=$(cat .java-version)
version=$(sed -n 's/^version=//p' target/maven-archiver/pom.properties)
jar="target/encryption-util-$version.jar"
safe_version=$(./mvnw -q help:evaluate -Dexpression=safe-buffers.version -DforceStdout)
repository=$(./mvnw -q help:evaluate -Dexpression=settings.localRepository -DforceStdout)
safe="$repository/io/descoped/safe/safe-buffers/$safe_version/safe-buffers-$safe_version.jar"
[ -f "$safe" ] || { echo "safe-buffers $safe_version is not in $repository: run ./mvnw package first" >&2; exit 1; }
# JSpecify is needed only to compile the library (requires static), so only jdeps gets it: the consumer compiles and
# runs without it, which shows that users need no JSpecify jar.
jspecify_version=$(./mvnw -q help:evaluate -Dexpression=jspecify.version -DforceStdout)
jspecify="$repository/org/jspecify/jspecify/$jspecify_version/jspecify-$jspecify_version.jar"
[ -f "$jspecify" ] || { echo "jspecify $jspecify_version is not in $repository: run ./mvnw package first" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$out/classes"
javac --release "$release" -Xlint:all -Werror --module-path "$jar:$safe" -d "$out/classes" $(find "$it/src" -name '*.java')

echo "== library module descriptor"
jar --describe-module --file "$jar"

echo "== jdeps: requires that are missing or unused"
jdeps --multi-release "$release" --module-path "$jar:$safe:$jspecify" --check io.descoped.encryption.util

echo "== module path"
java --enable-native-access=io.descoped.safe --module-path "$jar:$safe:$out/classes" --module consumer/consumer.Main module

echo "== class path"
java --enable-native-access=ALL-UNNAMED --class-path "$jar:$safe:$out/classes" consumer.Main classpath
