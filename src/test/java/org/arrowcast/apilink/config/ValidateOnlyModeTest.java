package org.arrowcast.apilink.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

class ValidateOnlyModeTest {

    private Level originalRootLevel;

    @BeforeEach
    void captureLogLevel() {
        Logger root = (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
        originalRootLevel = root.getLevel();
    }

    @AfterEach
    void restoreLogLevel() {
        Logger root = (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
        root.setLevel(originalRootLevel);
    }

    @Test
    void detectsValidateOnlyFromCliSystemPropertyAndEnvironmentVariable() {
        assertThat(ValidateOnlyRunner.isValidateOnlyRequested(
                new String[] { "--apilink.validate-only=true" }, k -> null, k -> null)).isTrue();
        assertThat(ValidateOnlyRunner.isValidateOnlyRequested(
                new String[] { "--apilink.validate-only=false" }, k -> "true", k -> "true")).isFalse();
        assertThat(ValidateOnlyRunner.isValidateOnlyRequested(
                new String[0], k -> "apilink.validate-only".equals(k) ? "true" : null, k -> null)).isTrue();
        assertThat(ValidateOnlyRunner.isValidateOnlyRequested(
                new String[0], k -> null, k -> "APILINK_VALIDATE_ONLY".equals(k) ? "true" : null)).isTrue();
        assertThat(ValidateOnlyRunner.isValidateOnlyRequested(
                new String[0], k -> null, k -> null)).isFalse();
    }

    @Test
    void validatesLocalProfileWithOAuthEnabledWithoutDatabaseOrBoundWebPortsAndCleanStdout() {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();

        int exitCode = ValidateOnlyRunner.run(
                new String[] {
                        "--spring.profiles.active=local",
                        "--apilink.validate-only=true"
                },
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );

        String stdout = outBuf.toString(StandardCharsets.UTF_8);
        String stderr = errBuf.toString(StandardCharsets.UTF_8);

        assertThat(exitCode).isZero();
        assertThat(stderr).isEmpty();
        assertThat(stdout)
                .startsWith("VALID")
                .contains("oauthEnabled=true")
                .contains("service=shop")
                .contains("shop__listOrders")
                .contains("shop__getOrder")
                .contains("shop__createOrderNote")
                // Must be free of ECS startup logs, secrets, and raw filesystem paths
                .doesNotContain("\"@timestamp\"")
                .doesNotContain("local-shop-secret")
                .doesNotContain("local-mcp-token")
                .doesNotContain("local-mock-commerce-oas30.yaml");
    }

    @Test
    void catchesStrictUnknownPropertyBindingFailureCleanlyToStderr() {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();

        int exitCode = ValidateOnlyRunner.run(
                new String[] {
                        "--spring.profiles.active=local",
                        "--apilink.validate-only=true",
                        "--apilink.nonexistent-typo=123"
                },
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );

        assertThat(exitCode).isEqualTo(1);
        assertThat(outBuf.toString(StandardCharsets.UTF_8)).isEmpty();
        assertThat(errBuf.toString(StandardCharsets.UTF_8))
                .contains("INVALID ApiLink configuration")
                .contains("nonexistent-typo");
    }

    @Test
    void aggregatesErrorsAcrossMultipleServicesWithoutAbortingOnFirstFailure() {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();

        int exitCode = ValidateOnlyRunner.run(
                new String[] {
                        "--spring.profiles.active=local",
                        "--apilink.validate-only=true",
                        // Corrupt shop's SHA-256
                        "--apilink.services.shop.spec-sha256=" + "0".repeat(64),
                        // Add a second broken service with a dangling operation selector
                        "--apilink.services.billing.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                        "--apilink.services.billing.spec-sha256=e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                        "--apilink.services.billing.base-url=http://127.0.0.1:18089",
                        "--apilink.services.billing.allowed-hosts[0]=127.0.0.1",
                        "--apilink.services.billing.auth.type=static-header",
                        "--apilink.services.billing.auth.header-name=X-Key",
                        "--apilink.services.billing.auth.value=dummy-key",
                        "--apilink.services.billing.expose.operation-ids[0]=doesNotExistOp"
                },
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );

        assertThat(exitCode).isEqualTo(1);
        assertThat(outBuf.toString(StandardCharsets.UTF_8)).isEmpty();
        String stderr = errBuf.toString(StandardCharsets.UTF_8);
        assertThat(stderr)
                .contains("INVALID ApiLink configuration")
                .contains("service 'shop'")
                .contains("SHA-256 mismatch")
                .contains("service 'billing'")
                .contains("doesNotExistOp");
    }
}
