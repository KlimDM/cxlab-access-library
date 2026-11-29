package ru.cxlab.access.token;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

public record AccessToken(
        String id,
        String sessionId,
        String accountId,
        Set<String> roles,
        Instant issuedAt,
        Instant expiresAt,
        String keyId) {

    public AccessToken {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(sessionId, "sessionId");
        Objects.requireNonNull(accountId, "accountId");
        roles = Set.copyOf(Objects.requireNonNull(roles, "roles"));
        Objects.requireNonNull(issuedAt, "issuedAt");
        Objects.requireNonNull(expiresAt, "expiresAt");
        Objects.requireNonNull(keyId, "keyId");
    }

    @Override
    public Set<String> roles() {
        return Set.copyOf(roles);
    }
}
