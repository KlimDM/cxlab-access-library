package ru.cxlab.access.core.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.exception.AuthenticationFailedException;
import ru.cxlab.access.core.exception.WeakPasswordException;
import ru.cxlab.access.core.memory.InMemoryAccountRepository;
import ru.cxlab.access.core.memory.InMemoryAuditLog;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.config.CryptoSettings;

class PasswordAuthenticationTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-26T12:00:00Z"), ZoneOffset.UTC);
    private static final String SOURCE = "10.0.0.1";

    private final CryptoServices crypto = CryptoServices.create(
            CryptoSettings.defaults().withPasswordHashing(1024, 1, 1, 1000));
    private final InMemoryAccountRepository accounts = new InMemoryAccountRepository();
    private final InMemoryAuditLog auditLog = new InMemoryAuditLog();
    private final PasswordService passwords = new PasswordService(accounts, crypto.passwordHasher(),
            new DefaultPasswordPolicy(), auditLog, CLOCK);
    private final LoginAttemptLimiter limiter = new LoginAttemptLimiter(
            new LoginAttemptSettings(3, Duration.ofMinutes(1), Duration.ofHours(1)));
    private final PasswordIdentityVerifier verifier = new PasswordIdentityVerifier(accounts, crypto.passwordHasher(),
            limiter, auditLog, CLOCK, crypto.random());

    private Account ivanov;

    @BeforeEach
    void setUp() {
        ivanov = new Account("acc-1", "ivanov", Map.of());
        accounts.save(ivanov);
        passwords.setPassword("admin:1", ivanov.id(), "Spring-Rain-42".toCharArray());
    }

    private String login(String login, String password) {
        return verifier.verify(new PasswordCredentials(login, password.toCharArray(), SOURCE));
    }

    private AuditRecord lastRecord() {
        List<AuditRecord> records = auditLog.records();
        return records.get(records.size() - 1);
    }

    @Test
    @DisplayName("Пароль хранится только как хеш; изменение пароля — в журнале без значения")
    void passwordStoredAsHash() {
        String hash = ivanov.passwordHash().orElseThrow();

        assertTrue(hash.startsWith("$argon2id$"));
        assertFalse(hash.contains("Spring"));
        AuditRecord record = auditLog.records().get(0);
        assertEquals(AuditEventType.PASSWORD_CHANGED, record.type());
        assertFalse(record.toString().contains("Spring"));
    }

    @Test
    @DisplayName("Слабый пароль отклоняется, хеш не меняется; массив пароля затирается")
    void weakPasswordRejected() {
        String before = ivanov.passwordHash().orElseThrow();
        char[] weak = "short".toCharArray();

        assertThrows(WeakPasswordException.class, () -> passwords.setPassword("admin:1", ivanov.id(), weak));

        assertEquals(before, ivanov.passwordHash().orElseThrow());
        assertEquals("DENIED:WEAK_PASSWORD", lastRecord().result());
        assertTrue(new String(weak).chars().allMatch(c -> c == 0), "пароль затерт после использования");
    }

    @Test
    @DisplayName("Вход по логину и паролю (логин без учета регистра); успех — в журнале")
    void successfulLogin() {
        assertEquals("acc-1", login("IVANOV", "Spring-Rain-42"));
        assertEquals(new AuditRecord(CLOCK.instant(), AuditEventType.LOGIN_SUCCEEDED, "account:acc-1",
                "source:10.0.0.1", "login", "SUCCESS"), lastRecord());
    }

    @Test
    @DisplayName("Неверный пароль и неизвестный логин — одинаковый отказ; причина только в журнале")
    void failuresLookTheSame() {
        AuthenticationFailedException badPassword = assertThrows(AuthenticationFailedException.class,
                () -> login("ivanov", "Wrong-Pass-99"));
        assertEquals("DENIED:BAD_PASSWORD", lastRecord().result());

        AuthenticationFailedException unknown = assertThrows(AuthenticationFailedException.class,
                () -> login("nobody", "Wrong-Pass-99"));
        assertEquals("DENIED:UNKNOWN_ACCOUNT", lastRecord().result());
        assertEquals("login:nobody", lastRecord().subject());

        assertEquals(badPassword.getMessage(), unknown.getMessage());
    }

    @Test
    @DisplayName("После 3 неудач подряд вход с источника заблокирован даже с верным паролем; событие в журнале")
    void lockoutAfterFailures() {
        for (int i = 0; i < 3; i++) {
            assertThrows(AuthenticationFailedException.class, () -> login("ivanov", "Wrong-Pass-99"));
        }
        assertEquals(AuditEventType.LOGIN_LOCKED, lastRecord().type());
        assertEquals("LOCKED:60s", lastRecord().result());

        assertThrows(AuthenticationFailedException.class, () -> login("ivanov", "Spring-Rain-42"));
        assertEquals("DENIED:LOCKED", lastRecord().result());

        String otherSource = verifier.verify(
                new PasswordCredentials("ivanov", "Spring-Rain-42".toCharArray(), "10.0.0.2"));
        assertEquals("acc-1", otherSource, "с другого источника вход возможен");
    }

    @Test
    @DisplayName("Заблокированная учетная запись не входит даже с верным паролем")
    void blockedAccountCannotLogin() {
        ivanov.block();

        assertThrows(AuthenticationFailedException.class, () -> login("ivanov", "Spring-Rain-42"));
        assertEquals("DENIED:ACCOUNT_INACTIVE", lastRecord().result());
    }

    @Test
    @DisplayName("Учетная запись без пароля не входит; недопустимые логин и источник не попадают в журнал как есть")
    void noPasswordAndUnsafeInput() {
        accounts.save(new Account("acc-2", "petrov", Map.of()));

        assertThrows(AuthenticationFailedException.class, () -> login("petrov", "Anything-123"));
        assertEquals("DENIED:NO_PASSWORD", lastRecord().result());

        assertThrows(AuthenticationFailedException.class, () -> verifier.verify(
                new PasswordCredentials("evil\nSUCCESS", "x".toCharArray(), "1.1.1.1\nfake")));
        assertEquals("login:<invalid>", lastRecord().subject());
        assertEquals("source:<invalid>", lastRecord().object());
    }
}
