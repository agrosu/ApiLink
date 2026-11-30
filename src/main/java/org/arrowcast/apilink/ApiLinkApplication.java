package org.arrowcast.apilink;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan("org.arrowcast.apilink.config")
public class ApiLinkApplication {

    public static void main(String[] args) {
        SpringApplication.run(ApiLinkApplication.class, args);
    }
}
