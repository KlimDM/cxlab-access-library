package ru.cxlab.access.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.admin.PolicyFile;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.token.TokenSettings;

class LoginResultTest {

    private static final Instant NOW = Instant.parse("2026-11-30T10:00:00Z");
    private static final String PASSWORD = "Spring-Rain-42";

    @Test
    @DisplayName("Результат входа сообщает срок действия токена из настроек библиотеки")
    void expiresAtFollowsTokenSettings() {
        AccessControl ac = AccessControl.builder()
                .clock(Clock.fixed(NOW, ZoneOffset.UTC))
                .tokenSettings(new TokenSettings(Duration.ofMinutes(10), Duration.ofMinutes(5)))
                .crypto(CryptoServices.create(CryptoSettings.defaults().withPasswordHashing(1024, 1, 1, 1000)))
                .build();
        Map<String, String> ids = PolicyFile.parse("""
                [roles]
                Employee = vacation:create
                [users]
                ivanov = Employee
                """).applyTo(ac.administration(), "system");
        ac.passwords().setPassword("system", ids.get("ivanov"), PASSWORD.toCharArray());

        LoginResult result = ac.login("ivanov", PASSWORD.toCharArray(), "10.0.0.1");

        assertEquals(NOW.plus(Duration.ofMinutes(10)), result.expiresAt());
        assertFalse(result.toString().contains(result.token()), "токен не попадает в toString");
    }
}
