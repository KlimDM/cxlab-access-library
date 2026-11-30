package ru.cxlab.access.jdbc;

import java.time.Clock;
import java.util.Objects;
import javax.sql.DataSource;
import ru.cxlab.access.token.AccessToken;
import ru.cxlab.access.token.TokenStore;

public final class JdbcTokenStore implements TokenStore {

    private static final String DELETE_EXPIRED = "DELETE FROM cx_token WHERE expires_at <= ?";
    private static final String INSERT = "INSERT INTO cx_token (token_id, account_id, session_id, expires_at, revoked) "
            + "VALUES (?, ?, ?, ?, FALSE)";
    private static final String IS_REVOKED = "SELECT revoked FROM cx_token WHERE token_id = ?";
    private static final String REVOKE = "UPDATE cx_token SET revoked = TRUE WHERE token_id = ?";
    private static final String INSERT_REVOKED = "INSERT INTO cx_token (token_id, account_id, session_id, "
            + "expires_at, revoked) VALUES (?, '-', '-', ?, TRUE)";
    private static final String REVOKE_ACCOUNT = "UPDATE cx_token SET revoked = TRUE "
            + "WHERE account_id = ? AND revoked = FALSE";
    private static final String REVOKE_SESSION = "UPDATE cx_token SET revoked = TRUE "
            + "WHERE session_id = ? AND revoked = FALSE";

    private final Jdbc jdbc;
    private final Clock clock;

    public JdbcTokenStore(DataSource dataSource, Clock clock) {
        this.jdbc = new Jdbc(dataSource);
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void recordIssued(AccessToken token) {
        Objects.requireNonNull(token, "token");
        jdbc.execute(connection -> {
            Jdbc.update(connection, DELETE_EXPIRED, clock.instant().getEpochSecond());
            return Jdbc.update(connection, INSERT, token.id(), token.accountId(), token.sessionId(),
                    token.expiresAt().getEpochSecond());
        });
    }

    @Override
    public boolean isRevoked(String tokenId) {
        Objects.requireNonNull(tokenId, "tokenId");
        return jdbc.transaction(connection ->
                Jdbc.single(connection, IS_REVOKED, rs -> rs.getBoolean(1), tokenId).orElse(false));
    }

    @Override
    public void revoke(String tokenId) {
        Objects.requireNonNull(tokenId, "tokenId");
        long keepUntil = clock.instant().plusSeconds(86_400).getEpochSecond();
        jdbc.execute(connection -> {
            if (Jdbc.update(connection, REVOKE, tokenId) == 0) {
                Jdbc.update(connection, INSERT_REVOKED, tokenId, keepUntil);
            }
            return null;
        });
    }

    @Override
    public int revokeAllForAccount(String accountId) {
        Objects.requireNonNull(accountId, "accountId");
        return jdbc.transaction(connection -> Jdbc.update(connection, REVOKE_ACCOUNT, accountId));
    }

    @Override
    public int revokeAllForSession(String sessionId) {
        Objects.requireNonNull(sessionId, "sessionId");
        return jdbc.transaction(connection -> Jdbc.update(connection, REVOKE_SESSION, sessionId));
    }
}
