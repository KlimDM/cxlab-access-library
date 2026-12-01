package ru.cxlab.access.token;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.config.CryptoProfile;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.token.exception.InvalidTokenException;
import ru.cxlab.access.token.session.Session;
import ru.cxlab.access.token.session.SessionManager;

class TokenServiceTest {

    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-26T10:00:00Z"));

    private static CryptoServices crypto(CryptoProfile profile) {
        return CryptoServices.create(CryptoSettings.defaults(profile).withPasswordHashing(1024, 1, 1, 1000));
    }

    private TokenService tokens(CryptoServices crypto) {
        return new TokenService(crypto.signer(crypto.generateSigningKey()), new InMemoryTokenStore(clock),
                new TokenSettings(Duration.ofMinutes(15), Duration.ofMinutes(10)), clock, crypto.random());
    }

    private Session session(CryptoServices crypto) {
        Session session = new SessionManager((a, r, c) -> { }, crypto.random(), clock, Duration.ofMinutes(10))
                .open("acc1");
        session.activateRole("Employee");
        return session;
    }

    @ParameterizedTest
    @EnumSource(CryptoProfile.class)
    @DisplayName("Выпущенный токен проверяется и содержит сеанс, учетную запись и активные роли")
    void issueAndVerify(CryptoProfile profile) {
        CryptoServices crypto = crypto(profile);
        TokenService tokens = tokens(crypto);
        Session session = session(crypto);

        AccessToken token = tokens.verify(tokens.issue(session));

        assertEquals(session.id(), token.sessionId());
        assertEquals("acc1", token.accountId());
        assertEquals(Set.of("Employee"), token.roles());
        assertEquals(clock.instant().plus(Duration.ofMinutes(15)), token.expiresAt());
    }

    @Test
    @DisplayName("Токен с истекшим сроком отклоняется")
    void expiredTokenRejected() {
        CryptoServices crypto = crypto(CryptoProfile.DEFAULT);
        TokenService tokens = tokens(crypto);
        String token = tokens.issue(session(crypto));

        clock.advance(Duration.ofMinutes(15));

        assertEquals(TokenFailure.EXPIRED,
                assertThrows(InvalidTokenException.class, () -> tokens.verify(token)).failure());
    }

    @Test
    @DisplayName("Подделка содержимого (например, добавление роли) обнаруживается по подписи")
    void tamperedPayloadRejected() {
        CryptoServices crypto = crypto(CryptoProfile.DEFAULT);
        TokenService tokens = tokens(crypto);
        String token = tokens.issue(session(crypto));
        String payload = new String(Base64.getUrlDecoder().decode(token.substring(0, token.indexOf('.'))),
                StandardCharsets.UTF_8);
        String forgedPayload = payload.replace("Employee", "Admin,Employee");
        String forged = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(forgedPayload.getBytes(StandardCharsets.UTF_8)) + token.substring(token.indexOf('.'));

        assertEquals(TokenFailure.BAD_SIGNATURE,
                assertThrows(InvalidTokenException.class, () -> tokens.verify(forged)).failure());
    }

    @Test
    @DisplayName("Токен, подписанный другим ключом, отклоняется")
    void foreignKeyRejected() {
        CryptoServices crypto = crypto(CryptoProfile.DEFAULT);
        String foreign = tokens(crypto).issue(session(crypto));

        assertEquals(TokenFailure.UNKNOWN_KEY,
                assertThrows(InvalidTokenException.class, () -> tokens(crypto).verify(foreign)).failure());
    }

    @Test
    @DisplayName("Искаженный токен — MALFORMED, без исключений других типов")
    void malformedRejected() {
        TokenService tokens = tokens(crypto(CryptoProfile.DEFAULT));

        for (String bad : new String[] {null, "", "abc", "a.b.c", "!!!.???", "dGVzdA.dGVzdA"}) {
            assertEquals(TokenFailure.MALFORMED,
                    assertThrows(InvalidTokenException.class, () -> tokens.verify(bad)).failure(), String.valueOf(bad));
        }
    }

    @Test
    @DisplayName("Отозванный токен отклоняется; отзыв всех токенов учетной записи и сеанса")
    void revocation() {
        CryptoServices crypto = crypto(CryptoProfile.DEFAULT);
        TokenService tokens = tokens(crypto);
        Session session = session(crypto);
        String first = tokens.issue(session);
        String second = tokens.issue(session);

        tokens.revoke(tokens.verify(first));
        assertEquals(TokenFailure.REVOKED,
                assertThrows(InvalidTokenException.class, () -> tokens.verify(first)).failure());
        tokens.verify(second);

        assertEquals(1, tokens.revokeAllForAccount("acc1"));
        assertThrows(InvalidTokenException.class, () -> tokens.verify(second));
        assertEquals(0, tokens.revokeAllForSession(session.id()), "все уже отозваны");
    }

    @Test
    @DisplayName("Сеанс завершается после заданного времени бездействия; активность продлевает его")
    void idleTimeout() {
        CryptoServices crypto = crypto(CryptoProfile.DEFAULT);
        SessionManager sessions = new SessionManager((a, r, c) -> { }, crypto.random(), clock, Duration.ofMinutes(10));
        Session session = sessions.open("acc1");

        clock.advance(Duration.ofMinutes(9));
        assertTrue(sessions.find(session.id()).isPresent());
        session.touch();
        clock.advance(Duration.ofMinutes(9));
        assertTrue(sessions.find(session.id()).isPresent(), "активность продлила сеанс");

        clock.advance(Duration.ofMinutes(10));
        assertTrue(sessions.find(session.id()).isEmpty(), "10 минут бездействия — сеанс завершен");
        assertFalse(session.isOpen());
    }

    @Test
    @DisplayName("При закрытии всех сеансов учетной записи они больше не находятся")
    void closeAllForAccount() {
        CryptoServices crypto = crypto(CryptoProfile.DEFAULT);
        SessionManager sessions = new SessionManager((a, r, c) -> { }, crypto.random(), clock, Duration.ofMinutes(10));
        Session a = sessions.open("acc1");
        Session b = sessions.open("acc1");
        Session other = sessions.open("acc2");

        assertEquals(2, sessions.closeAllForAccount("acc1").size());

        assertTrue(sessions.find(a.id()).isEmpty());
        assertTrue(sessions.find(b.id()).isEmpty());
        assertTrue(sessions.find(other.id()).isPresent());
    }

    @Test
    @DisplayName("Значения по умолчанию — 15 минут; срок токена не больше 12 часов")
    void settings() {
        assertEquals(Duration.ofMinutes(15), TokenSettings.defaults().tokenLifetime());
        assertThrows(IllegalArgumentException.class,
                () -> new TokenSettings(Duration.ofHours(13), Duration.ofMinutes(5)));
        assertThrows(IllegalArgumentException.class, () -> new TokenSettings(Duration.ofMinutes(5), Duration.ZERO));
    }

    private static final class MutableClock extends Clock {

        private Instant now;

        MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
