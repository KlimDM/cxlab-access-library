package ru.cxlab.access.core.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class PasswordPolicyAndLimiterTest {

    private final PasswordPolicy policy = new DefaultPasswordPolicy();

    @Test
    @DisplayName("Пароль по умолчанию — от 12 символов, минимум 3 класса символов, без логина")
    void defaultPasswordPolicy() {
        assertEquals(Optional.empty(), policy.violation("ivanov", "Spring-Rain-42".toCharArray()));
        assertEquals(Optional.of("TOO_SHORT"), policy.violation("ivanov", "Sh0rt-pw".toCharArray()));
        assertEquals(Optional.of("TOO_SIMPLE"), policy.violation("ivanov", "onlylowercaseletters".toCharArray()));
        assertEquals(Optional.of("REPEATED_CHARACTER"), policy.violation("ivanov", "aaaaaaaaaaaaaa".toCharArray()));
        assertEquals(Optional.of("CONTAINS_LOGIN"), policy.violation("ivanov", "My-IVANOV-pass1".toCharArray()));
        assertEquals(Optional.of("TOO_LONG"), policy.violation("ivanov", ("Aa1-".repeat(40)).toCharArray()));
        assertEquals(Optional.of("TOO_SHORT"), policy.violation("ivanov", null));
        assertThrows(IllegalArgumentException.class, () -> new DefaultPasswordPolicy(4));
    }

    @Test
    @DisplayName("Политика логина по умолчанию — LoginFormat (латинские буквы, 3–32)")
    void defaultLoginPolicy() {
        LoginPolicy loginPolicy = new DefaultLoginPolicy();

        assertTrue(loginPolicy.isAllowed("DSKlimenko"));
        assertFalse(loginPolicy.isAllowed("ivanov2"));
    }

    @Test
    @DisplayName("После N неуспешных попыток вход с источника блокируется, время блокировки растет")
    void lockoutGrows() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(
                new LoginAttemptSettings(3, Duration.ofMinutes(1), Duration.ofMinutes(10)));
        Instant now = Instant.parse("2026-11-26T10:00:00Z");
        String key = "ivanov|10.0.0.1";

        assertEquals(Optional.empty(), limiter.recordFailure(key, now));
        assertEquals(Optional.empty(), limiter.recordFailure(key, now));
        assertEquals(Optional.of(Duration.ofMinutes(1)), limiter.recordFailure(key, now));
        assertTrue(limiter.lockedUntil(key, now.plusSeconds(30)).isPresent());
        assertFalse(limiter.lockedUntil(key, now.plusSeconds(61)).isPresent(), "блокировка истекла");

        Instant later = now.plusSeconds(61);
        limiter.recordFailure(key, later);
        limiter.recordFailure(key, later);
        assertEquals(Optional.of(Duration.ofMinutes(2)), limiter.recordFailure(key, later),
                "второй раз — вдвое дольше");

        for (int round = 0; round < 5; round++) {
            limiter.recordFailure(key, later);
            limiter.recordFailure(key, later);
            limiter.recordFailure(key, later);
        }
        assertEquals(Optional.of(Duration.ofMinutes(10)), limiter.recordFailure(key, later).or(() -> {
            limiter.recordFailure(key, later);
            return limiter.recordFailure(key, later);
        }), "рост ограничен максимумом");
    }

    @Test
    @DisplayName("Блокировка — для пары «учетная запись — источник»; успешный вход сбрасывает счетчик")
    void lockoutIsPerSourceAndResets() {
        LoginAttemptLimiter limiter = new LoginAttemptLimiter(
                new LoginAttemptSettings(2, Duration.ofMinutes(1), Duration.ofMinutes(10)));
        Instant now = Instant.parse("2026-11-26T10:00:00Z");

        limiter.recordFailure("ivanov|10.0.0.1", now);
        limiter.recordFailure("ivanov|10.0.0.1", now);

        assertTrue(limiter.lockedUntil("ivanov|10.0.0.1", now).isPresent());
        assertFalse(limiter.lockedUntil("ivanov|10.0.0.2", now).isPresent(), "другой источник не заблокирован");

        limiter.recordFailure("petrov|10.0.0.1", now);
        limiter.reset("petrov|10.0.0.1");
        assertEquals(Optional.empty(), limiter.recordFailure("petrov|10.0.0.1", now), "счетчик сброшен");
    }

    @Test
    @DisplayName("Настройки ограничения попыток проверяются; значения по умолчанию — 5 попыток, 1 минута")
    void limiterSettings() {
        assertEquals(5, LoginAttemptSettings.defaults().maxAttempts());
        assertEquals(Duration.ofMinutes(1), LoginAttemptSettings.defaults().initialLockout());
        assertThrows(IllegalArgumentException.class,
                () -> new LoginAttemptSettings(0, Duration.ofMinutes(1), Duration.ofMinutes(2)));
        assertThrows(IllegalArgumentException.class,
                () -> new LoginAttemptSettings(3, Duration.ofMinutes(5), Duration.ofMinutes(1)));
    }
}
