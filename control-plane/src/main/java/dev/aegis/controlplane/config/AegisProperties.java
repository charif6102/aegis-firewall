package dev.aegis.controlplane.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** Settings under {@code aegis.*}; every value can be set from an environment variable (see application.yml). */
@ConfigurationProperties(prefix = "aegis")
public record AegisProperties(Engine engine, Jwt jwt, Bootstrap bootstrap) {

    /** Where the Python engine runs and how long a call may take (runs can wait on a model). */
    public record Engine(String baseUrl, Duration timeout) {}

    /** HS256 signing secret (32+ bytes), token lifetime and issuer. */
    public record Jwt(String secret, Duration ttl, String issuer) {}

    /** First tenant and admin created on an empty database. */
    public record Bootstrap(String adminUsername, String adminPassword, String tenant, String engineApiKey) {}
}
