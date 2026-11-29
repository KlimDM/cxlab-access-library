package ru.cxlab.access.token.session;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import ru.cxlab.access.crypto.Randomness;

public final class SessionManager {

    private final RoleActivationGuard guard;
    private final Randomness random;
    private final Clock clock;
    private final Duration idleTimeout;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();

    public SessionManager(RoleActivationGuard guard, Randomness random, Clock clock, Duration idleTimeout) {
        this.guard = Objects.requireNonNull(guard, "guard");
        this.random = Objects.requireNonNull(random, "random");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.idleTimeout = Objects.requireNonNull(idleTimeout, "idleTimeout");
        if (idleTimeout.isNegative() || idleTimeout.isZero()) {
            throw new IllegalArgumentException("idleTimeout must be positive");
        }
    }

    public Session open(String accountId) {
        Session session = new Session(random.identifier(), accountId, guard, clock);
        sessions.put(session.id(), session);
        return session;
    }

    public Optional<Session> find(String sessionId) {
        if (sessionId == null) {
            return Optional.empty();
        }
        Session session = sessions.get(sessionId);
        if (session == null) {
            return Optional.empty();
        }
        if (!session.isOpen() || session.isIdleExpired(idleTimeout)) {
            close(sessionId);
            return Optional.empty();
        }
        return Optional.of(session);
    }

    public void close(String sessionId) {
        Session session = sessions.remove(sessionId);
        if (session != null) {
            session.close();
        }
    }

    public List<String> closeAllForAccount(String accountId) {
        List<String> closed = sessions.values().stream()
                .filter(session -> session.accountId().equals(accountId))
                .map(Session::id)
                .toList();
        closed.forEach(this::close);
        return closed;
    }
}
