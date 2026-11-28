package ru.cxlab.access.core.auth;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

public final class LoginAttemptLimiter {

    private record State(int failures, int lockouts, Instant lockedUntil) {
    }

    private final LoginAttemptSettings settings;
    private final Map<String, State> states = new ConcurrentHashMap<>();

    public LoginAttemptLimiter(LoginAttemptSettings settings) {
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    public Optional<Instant> lockedUntil(String key, Instant now) {
        State state = states.get(key);
        if (state == null || state.lockedUntil() == null || !now.isBefore(state.lockedUntil())) {
            return Optional.empty();
        }
        return Optional.of(state.lockedUntil());
    }

    public Optional<Duration> recordFailure(String key, Instant now) {
        Duration[] lockout = new Duration[1];
        states.compute(key, (k, current) -> {
            State state = current == null ? new State(0, 0, null) : current;
            int failures = state.failures() + 1;
            if (failures < settings.maxAttempts()) {
                return new State(failures, state.lockouts(), state.lockedUntil());
            }
            int lockouts = state.lockouts() + 1;
            lockout[0] = lockoutFor(lockouts);
            return new State(0, lockouts, now.plus(lockout[0]));
        });
        return Optional.ofNullable(lockout[0]);
    }

    public void reset(String key) {
        states.remove(key);
    }

    private Duration lockoutFor(int lockouts) {
        Duration duration = settings.initialLockout();
        for (int i = 1; i < lockouts; i++) {
            duration = duration.multipliedBy(2);
            if (duration.compareTo(settings.maxLockout()) >= 0) {
                return settings.maxLockout();
            }
        }
        return duration;
    }
}
