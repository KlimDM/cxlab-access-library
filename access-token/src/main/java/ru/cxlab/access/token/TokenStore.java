package ru.cxlab.access.token;

public interface TokenStore {

    void recordIssued(AccessToken token);

    boolean isRevoked(String tokenId);

    void revoke(String tokenId);

    int revokeAllForAccount(String accountId);

    int revokeAllForSession(String sessionId);
}
