package ru.cxlab.access.core;

import java.util.Objects;

public record LoginResult(String token, String sessionId, String accountId) {

    public LoginResult {
        Objects.requireNonNull(token, "token");
        Objects.requireNonNull(sessionId, "sessionId");
        Objects.requireNonNull(accountId, "accountId");
    }

    @Override
    public String toString() {
        return "LoginResult[sessionId=" + sessionId + ", accountId=" + accountId + ", token=***]";
    }
}
