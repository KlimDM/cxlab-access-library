package ru.cxlab.access.token;

import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class InMemoryTokenStore implements TokenStore {

    private final Clock clock;
    private final Map<String, AccessToken> issued = new ConcurrentHashMap<>();
    private final Set<String> revoked = ConcurrentHashMap.newKeySet();

    public InMemoryTokenStore(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void recordIssued(AccessToken token) {
        Objects.requireNonNull(token, "token");
        removeExpired();
        issued.put(token.id(), token);
    }

    @Override
    public boolean isRevoked(String tokenId) {
        return revoked.contains(tokenId);
    }

    @Override
    public void revoke(String tokenId) {
        Objects.requireNonNull(tokenId, "tokenId");
        revoked.add(tokenId);
    }

    @Override
    public int revokeAllForAccount(String accountId) {
        return revokeMatching(issued.values().stream()
                .filter(token -> token.accountId().equals(accountId)).map(AccessToken::id).toList());
    }

    @Override
    public int revokeAllForSession(String sessionId) {
        return revokeMatching(issued.values().stream()
                .filter(token -> token.sessionId().equals(sessionId)).map(AccessToken::id).toList());
    }

    private int revokeMatching(List<String> ids) {
        int count = 0;
        for (String id : ids) {
            if (revoked.add(id)) {
                count++;
            }
        }
        return count;
    }

    private void removeExpired() {
        issued.values().removeIf(token -> !clock.instant().isBefore(token.expiresAt()));
        revoked.removeIf(id -> !issued.containsKey(id));
    }
}
