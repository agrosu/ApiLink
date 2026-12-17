package org.arrowcast.apilink;

import org.arrowcast.apilink.config.ValidateOnlyRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan("org.arrowcast.apilink.config")
public class ApiLinkApplication {

    public static void main(String[] args) {
        if (ValidateOnlyRunner.isValidateOnlyRequested(args)) {
            int exitCode = ValidateOnlyRunner.run(args, System.out, System.err);
            System.exit(exitCode);
            return;
        }
        SpringApplication.run(ApiLinkApplication.class, args);
    }
}
