package ru.cxlab.access.token.session;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

public final class Session {

    private final String id;
    private final String accountId;
    private final Instant createdAt;
    private final RoleActivationGuard guard;
    private final Clock clock;
    private volatile Instant lastActivity;
    private volatile Set<String> activeRoles = Set.of();
    private volatile boolean open = true;

    public Session(String id, String accountId, RoleActivationGuard guard, Clock clock) {
        this.id = requireNonBlank(id, "id");
        this.accountId = requireNonBlank(accountId, "accountId");
        this.guard = Objects.requireNonNull(guard, "guard");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.createdAt = clock.instant();
        this.lastActivity = createdAt;
    }

    public String id() {
        return id;
    }

    public String accountId() {
        return accountId;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant lastActivity() {
        return lastActivity;
    }

    public Set<String> activeRoles() {
        return Set.copyOf(activeRoles);
    }

    public synchronized void activateRole(String role) {
        Objects.requireNonNull(role, "role");
        if (activeRoles.contains(role)) {
            touch();
            return;
        }
        guard.check(accountId, activeRoles, role);
        Set<String> updated = new LinkedHashSet<>(activeRoles);
        updated.add(role);
        activeRoles = Set.copyOf(updated);
        touch();
    }

    public synchronized void deactivateRole(String role) {
        Objects.requireNonNull(role, "role");
        Set<String> updated = new LinkedHashSet<>(activeRoles);
        updated.remove(role);
        activeRoles = Set.copyOf(updated);
        touch();
    }

    public void touch() {
        lastActivity = clock.instant();
    }

    public boolean isIdleExpired(Duration idleTimeout) {
        Objects.requireNonNull(idleTimeout, "idleTimeout");
        return !clock.instant().isBefore(lastActivity.plus(idleTimeout));
    }

    public boolean isOpen() {
        return open;
    }

    public void close() {
        open = false;
    }

    private static String requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }
}
