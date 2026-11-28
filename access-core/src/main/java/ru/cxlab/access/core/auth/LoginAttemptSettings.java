package ru.cxlab.access.core.auth;

import java.time.Duration;
import java.util.Objects;

public record LoginAttemptSettings(int maxAttempts, Duration initialLockout, Duration maxLockout) {

    public static final int DEFAULT_MAX_ATTEMPTS = 5;
    public static final Duration DEFAULT_INITIAL_LOCKOUT = Duration.ofMinutes(1);
    public static final Duration DEFAULT_MAX_LOCKOUT = Duration.ofHours(24);

    public LoginAttemptSettings {
        Objects.requireNonNull(initialLockout, "initialLockout");
        Objects.requireNonNull(maxLockout, "maxLockout");
        if (maxAttempts < 1 || maxAttempts > 100) {
            throw new IllegalArgumentException("maxAttempts must be between 1 and 100");
        }
        if (initialLockout.isNegative() || initialLockout.isZero() || maxLockout.compareTo(initialLockout) < 0) {
            throw new IllegalArgumentException("invalid lockout durations");
        }
    }

    public static LoginAttemptSettings defaults() {
        return new LoginAttemptSettings(DEFAULT_MAX_ATTEMPTS, DEFAULT_INITIAL_LOCKOUT, DEFAULT_MAX_LOCKOUT);
    }
}
