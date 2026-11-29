package ru.cxlab.access.token;

import java.time.Duration;
import java.util.Objects;

public record TokenSettings(Duration tokenLifetime, Duration idleTimeout) {

    public static final Duration DEFAULT_TOKEN_LIFETIME = Duration.ofMinutes(15);
    public static final Duration DEFAULT_IDLE_TIMEOUT = Duration.ofMinutes(15);
    public static final Duration MAX_TOKEN_LIFETIME = Duration.ofHours(12);

    public TokenSettings {
        Objects.requireNonNull(tokenLifetime, "tokenLifetime");
        Objects.requireNonNull(idleTimeout, "idleTimeout");
        if (tokenLifetime.isNegative() || tokenLifetime.isZero() || tokenLifetime.compareTo(MAX_TOKEN_LIFETIME) > 0) {
            throw new IllegalArgumentException("tokenLifetime must be positive and at most 12 hours");
        }
        if (idleTimeout.isNegative() || idleTimeout.isZero()) {
            throw new IllegalArgumentException("idleTimeout must be positive");
        }
    }

    public static TokenSettings defaults() {
        return new TokenSettings(DEFAULT_TOKEN_LIFETIME, DEFAULT_IDLE_TIMEOUT);
    }
}
