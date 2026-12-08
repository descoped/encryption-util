/**
 * The tests, as a module of their own that uses the library the way an application module does: it requires the
 * library and reaches only its exported API (and safe-buffers', which the library requires transitively). Open, so
 * that JUnit can reach the test classes. The canary harness runs {@code CanarySubject} from this module in a child JVM.
 */
open module io.descoped.encryption.util.test {
    requires io.descoped.encryption.util;
    requires io.descoped.safe.test.support;
    requires org.junit.jupiter.api;
    requires org.junit.jupiter.params;
}
