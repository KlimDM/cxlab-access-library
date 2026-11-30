package ru.cxlab.access.core;

import java.time.Instant;
import java.util.Objects;

public record LoginResult(String token, String sessionId, String accountId, Instant expiresAt) {

    public LoginResult {
        Objects.requireNonNull(token, "token");
        Objects.requireNonNull(sessionId, "sessionId");
        Objects.requireNonNull(accountId, "accountId");
        Objects.requireNonNull(expiresAt, "expiresAt");
    }

    @Override
    public String toString() {
        return "LoginResult[sessionId=" + sessionId + ", accountId=" + accountId + ", expiresAt=" + expiresAt
                + ", token=***]";
    }
}
