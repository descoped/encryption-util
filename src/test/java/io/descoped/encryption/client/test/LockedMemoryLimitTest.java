package io.descoped.encryption.client.test;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * {@code decryptInto} uses no locked memory: in a child JVM whose locked-memory limit ({@code ulimit -l}) is 64 KiB,
 * with {@code safe.memory.lock=required}, a 64 MiB plaintext decrypts into a heap array, while {@code decrypt} into a
 * {@code Secret} is refused, which shows the limit holds. Linux only: it is where safe-buffers locks memory against
 * {@code RLIMIT_MEMLOCK}, and where CI runs.
 */
class LockedMemoryLimitTest {

    private static final String SUBJECT = "io.descoped.encryption.util.test/"
            + "io.descoped.encryption.client.test.LockedMemorySubject";

    @TempDir
    Path dir;

    @Test
    void aLargePlaintextDecryptsIntoTheHeapUnderALowLockedMemoryLimit() throws Exception {
        assumeTrue(System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("linux"),
                "the locked-memory limit is tested on Linux");
        String modulePath = System.getProperty("jdk.module.path");
        assertNotNull(modulePath, "run the tests as a named module");
        String java = ProcessHandle.current().info().command()
                .orElse(Path.of(System.getProperty("java.home"), "bin", "java").toString());

        List<String> command = new ArrayList<>(List.of("/bin/sh", "-c", "ulimit -l 64 && exec \"$@\"", "sh", java,
                "--enable-native-access=io.descoped.safe", "-Xmx512m", "-XX:-CreateCoredumpOnCrash",
                "-XX:ErrorFile=" + dir.resolve("hs_err_%p.log"),
                "--module-path", modulePath, "--module", SUBJECT));
        Path log = dir.resolve("subject.log");
        Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if (!process.waitFor(2, TimeUnit.MINUTES)) {
            process.destroyForcibly().waitFor();
            throw new AssertionError("The subject did not finish within 2 minutes:\n"
                    + Files.readString(log, StandardCharsets.UTF_8));
        }
        String output = Files.readString(log, StandardCharsets.UTF_8);

        assertEquals(0, process.exitValue(), output);
        assertTrue(output.contains("DECRYPT INTO true"), output);
        assertTrue(output.contains("DECRYPT REFUSED true"), output);
    }
}
