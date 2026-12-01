package ru.cxlab.access.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.admin.AccessAdministration;
import ru.cxlab.access.core.exception.SodConflictException;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.exception.AuthenticationFailedException;
import ru.cxlab.access.core.memory.InMemoryAccountRepository;
import ru.cxlab.access.core.memory.InMemoryAuditLog;
import ru.cxlab.access.core.policy.AttributeProvider;
import ru.cxlab.access.core.policy.AttributeRule;
import ru.cxlab.access.core.policy.Decision;
import ru.cxlab.access.core.policy.DecisionReason;
import ru.cxlab.access.core.policy.RuleTarget;
import ru.cxlab.access.core.policy.condition.AllOf;
import ru.cxlab.access.core.policy.condition.AttributeEquals;
import ru.cxlab.access.core.policy.condition.AttributeSource;
import ru.cxlab.access.core.policy.condition.SubjectEqualsResource;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.SodConstraint;
import ru.cxlab.access.core.rbac.SodKind;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.token.exception.InvalidTokenException;
import ru.cxlab.access.token.TokenFailure;
import ru.cxlab.access.token.TokenSettings;
import ru.cxlab.access.token.exception.RoleActivationDeniedException;

class AccessControlScenarioTest {

    private static final String ADMIN = "admin:1";
    private static final String SOURCE = "10.0.0.1";
    private static final String PASSWORD = "Spring-Rain-42";

    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-26T11:00:00Z"));
    private final AccessControl ac = AccessControl.builder()
            .clock(clock)
            .crypto(CryptoServices.create(CryptoSettings.defaults().withPasswordHashing(1024, 1, 1, 1000)))
            .tokenSettings(new TokenSettings(Duration.ofMinutes(15), Duration.ofMinutes(10)))
            .build();
    private final AccessAdministration admin = ac.administration();

    private String ivanov;
    private String sidorov;
    private AttributeProvider pip;

    @BeforeEach
    void setUp() {
        admin.createRole(ADMIN, "Employee");
        admin.grantPermission(ADMIN, "Employee", new Permission("request", "create"));
        admin.grantPermission(ADMIN, "Employee", new Permission("request", "read"));
        admin.grantPermission(ADMIN, "Employee", new Permission("request", "update"));
        admin.createRole(ADMIN, "Manager");
        admin.grantPermission(ADMIN, "Manager", new Permission("request", "approve"));
        admin.addInheritance(ADMIN, "Manager", "Employee");
        admin.createRole(ADMIN, "Accountant");
        admin.grantPermission(ADMIN, "Accountant", new Permission("payment", "create"));
        admin.createRole(ADMIN, "FinancialController");
        admin.grantPermission(ADMIN, "FinancialController", new Permission("payment", "approve"));
        admin.createRole(ADMIN, "Auditor");
        admin.grantPermission(ADMIN, "Auditor", new Permission("payment", "read"));

        admin.addSodConstraint(ADMIN, new SodConstraint(
                "payment-approval", SodKind.STATIC, Set.of("Accountant", "FinancialController"), 2));
        admin.addSodConstraint(ADMIN, new SodConstraint(
                "payment-audit", SodKind.DYNAMIC, Set.of("Accountant", "Auditor"), 2));
        admin.addAttributeRule(ADMIN, new AttributeRule("author-edits-draft",
                new RuleTarget("request", "update"),
                AllOf.of(new SubjectEqualsResource("id", "authorId"),
                        new AttributeEquals(AttributeSource.RESOURCE, "status", "DRAFT"))));

        ivanov = admin.createAccount(ADMIN, "ivanov", Map.of("department", "finance")).id();
        sidorov = admin.createAccount(ADMIN, "sidorov", Map.of("department", "finance")).id();
        admin.assignRole(ADMIN, ivanov, "Employee");
        admin.assignRole(ADMIN, ivanov, "Accountant");
        admin.assignRole(ADMIN, ivanov, "Auditor");
        admin.assignRole(ADMIN, sidorov, "Manager");
        ac.passwords().setPassword(ADMIN, ivanov, PASSWORD.toCharArray());
        ac.passwords().setPassword(ADMIN, sidorov, PASSWORD.toCharArray());

        Map<String, Map<String, String>> requests = Map.of(
                "17", Map.of("authorId", ivanov, "status", "DRAFT"),
                "18", Map.of("authorId", sidorov, "status", "DRAFT"));
        pip = (type, id) -> type.equals("request") ? requests.get(id) : Map.of();
    }

    private String login(String login, String... roles) {
        String token = ac.login(login, PASSWORD.toCharArray(), SOURCE).token();
        for (String role : roles) {
            token = ac.activateRole(token, role);
        }
        return token;
    }

    private Decision decide(String token, String type, String id, String operation) {
        return ac.decisionPoint().decide(ac.request(pip, ac.authenticate(token), type, id, operation));
    }

    @Test
    @DisplayName("Сценарий главы 3: вход по паролю, токены, роли, правило, SSD, DSD, блокировка, журнал")
    void endToEndScenario() {
        String ivanovToken = login("ivanov", "Employee");
        String sidorovToken = login("sidorov", "Manager");

        assertTrue(decide(ivanovToken, "request", null, "create").permitted());
        assertTrue(decide(ivanovToken, "request", "17", "update").permitted(), "свой черновик");
        assertEquals(DecisionReason.ATTRIBUTE_RULE_FAILED, decide(ivanovToken, "request", "18", "update").reason());
        assertEquals(DecisionReason.NO_PERMISSION, decide(ivanovToken, "request", "17", "approve").reason());
        assertTrue(decide(sidorovToken, "request", "17", "approve").permitted());

        String accountantToken = ac.activateRole(ivanovToken, "Accountant");
        assertThrows(RoleActivationDeniedException.class, () -> ac.activateRole(accountantToken, "Auditor"), "DSD");
        String auditorToken = ac.activateRole(ac.deactivateRole(accountantToken, "Accountant"), "Auditor");
        assertTrue(decide(auditorToken, "payment", "5", "read").permitted());

        assertThrows(SodConflictException.class, () -> admin.assignRole(ADMIN, ivanov, "FinancialController"), "SSD");

        admin.blockAccount(ADMIN, ivanov);
        assertEquals(TokenFailure.REVOKED, assertThrows(InvalidTokenException.class,
                () -> ac.authenticate(auditorToken)).failure(), "блокировка отзывает токены");
        assertThrows(AuthenticationFailedException.class, () -> login("ivanov"));

        List<AuditEventType> types = ac.auditRecords().stream().map(AuditRecord::type).toList();
        assertTrue(types.contains(AuditEventType.LOGIN_SUCCEEDED));
        assertTrue(types.contains(AuditEventType.LOGIN_FAILED));
        assertTrue(types.contains(AuditEventType.TOKEN_REVOKED));
        assertTrue(types.contains(AuditEventType.ROLE_ACTIVATION_DENIED));
    }

    @Test
    @DisplayName("При входе система активирует назначенные роли, кроме конфликтующих по DSD")
    void loginActivatesNonConflictingRoles() {
        String token = ac.login("ivanov", PASSWORD.toCharArray(), SOURCE).token();

        assertEquals(Set.of("Accountant", "Employee"), ac.authenticate(token).activeRoles(),
                "Auditor конфликтует с Accountant (DSD) и не активирован");
        assertEquals(Set.of("Manager"),
                ac.authenticate(ac.login("sidorov", PASSWORD.toCharArray(), SOURCE).token()).activeRoles());
    }

    @Test
    @DisplayName("Смена режима работы (Accountant → Auditor) выпускает новый токен, старый отозван")
    void switchingRoleReissuesToken() {
        String first = ac.login("ivanov", PASSWORD.toCharArray(), SOURCE).token();

        String second = ac.activateRole(ac.deactivateRole(first, "Accountant"), "Auditor");

        assertNotEquals(first, second);
        assertEquals(TokenFailure.REVOKED,
                assertThrows(InvalidTokenException.class, () -> ac.authenticate(first)).failure());
        assertEquals(Set.of("Auditor", "Employee"), ac.authenticate(second).activeRoles());
    }

    @Test
    @DisplayName("Выход закрывает сеанс и отзывает токен; событие в журнале")
    void logout() {
        String token = login("ivanov", "Employee");

        ac.logout(token);

        assertThrows(InvalidTokenException.class, () -> ac.authenticate(token));
        AuditRecord last = ac.auditRecords().get(ac.auditRecords().size() - 1);
        assertEquals(AuditEventType.LOGOUT, last.type());
    }

    @Test
    @DisplayName("Назначение или отзыв роли отзывает токены пользователя — нужен повторный вход")
    void roleChangeRevokesTokens() {
        String token = login("sidorov", "Manager");

        admin.assignRole(ADMIN, sidorov, "Auditor");

        assertThrows(InvalidTokenException.class, () -> ac.authenticate(token));
        String fresh = login("sidorov", "Manager", "Auditor");
        assertTrue(decide(fresh, "payment", "5", "read").permitted());
    }

    @Test
    @DisplayName("После 10 минут бездействия сеанс завершается, токен перестает действовать")
    void idleSessionExpires() {
        String token = login("ivanov", "Employee");

        clock.advance(Duration.ofMinutes(2));
        assertTrue(decide(token, "request", "17", "read").permitted(), "активность продлевает сеанс");
        clock.advance(Duration.ofMinutes(10));

        assertEquals(TokenFailure.SESSION_CLOSED,
                assertThrows(InvalidTokenException.class, () -> ac.authenticate(token)).failure());
    }

    @Test
    @DisplayName("Срок токена ограничен — после 15 минут токен отклоняется даже при активном сеансе")
    void tokenExpires() {
        String token = login("ivanov", "Employee");
        for (int i = 0; i < 3; i++) {
            clock.advance(Duration.ofMinutes(4));
            ac.authenticate(token);
        }
        clock.advance(Duration.ofMinutes(3));

        assertEquals(TokenFailure.EXPIRED,
                assertThrows(InvalidTokenException.class, () -> ac.authenticate(token)).failure());
    }

    @Test
    @DisplayName("Неверный пароль — отказ; массив пароля затирается после вызова")
    void loginFailureAndPasswordWipe() {
        char[] password = "Wrong-Pass-99".toCharArray();

        assertThrows(AuthenticationFailedException.class, () -> ac.login("ivanov", password, SOURCE));
        assertTrue(new String(password).chars().allMatch(c -> c == 0));
    }

    @Test
    @DisplayName("Сборщик: любой компонент можно заменить; журнал наружу — только для чтения")
    void builderUsesProvidedComponents() {
        InMemoryAccountRepository accounts = new InMemoryAccountRepository();
        InMemoryAuditLog auditLog = new InMemoryAuditLog();
        AccessControl custom = AccessControl.builder().accounts(accounts).auditLog(auditLog)
                .crypto(CryptoServices.create(CryptoSettings.defaults().withPasswordHashing(1024, 1, 1, 1000)))
                .build();

        String id = custom.administration().createAccount(ADMIN, "petrov", Map.of()).id();

        assertTrue(accounts.findById(id).isPresent());
        assertEquals(auditLog.records(), custom.auditRecords());
        assertThrows(UnsupportedOperationException.class, () -> custom.auditRecords().clear());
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
