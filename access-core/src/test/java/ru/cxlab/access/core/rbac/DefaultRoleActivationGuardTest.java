package ru.cxlab.access.core.rbac;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.admin.DefaultAccessAdministration;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.memory.InMemoryAccountRepository;
import ru.cxlab.access.core.memory.InMemoryAttributeRuleRepository;
import ru.cxlab.access.core.memory.InMemoryAuditLog;
import ru.cxlab.access.core.memory.InMemoryRoleAssignmentRepository;
import ru.cxlab.access.core.memory.InMemoryRoleRepository;
import ru.cxlab.access.core.memory.InMemorySodConstraintRepository;
import ru.cxlab.access.token.exception.RoleActivationDeniedException;
import ru.cxlab.access.token.session.Session;

class DefaultRoleActivationGuardTest {

    private static final String ADMIN = "admin:1";
    private static final Instant NOW = Instant.parse("2026-11-25T10:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    private final InMemoryAccountRepository accounts = new InMemoryAccountRepository();
    private final InMemoryRoleRepository roles = new InMemoryRoleRepository();
    private final InMemoryRoleAssignmentRepository assignments = new InMemoryRoleAssignmentRepository();
    private final InMemorySodConstraintRepository sodConstraints = new InMemorySodConstraintRepository();
    private final InMemoryAuditLog auditLog = new InMemoryAuditLog();
    private final DefaultAccessAdministration admin = new DefaultAccessAdministration(
            accounts, roles, assignments, sodConstraints, new InMemoryAttributeRuleRepository(), auditLog, CLOCK);
    private final DefaultRoleActivationGuard guard = new DefaultRoleActivationGuard(
            accounts, roles, assignments, sodConstraints, auditLog, CLOCK);

    private String ivanov;
    private Session session;

    @BeforeEach
    void setUp() {
        admin.createRole(ADMIN, "Accountant");
        admin.createRole(ADMIN, "FinancialController");
        admin.createRole(ADMIN, "ChiefAccountant");
        admin.createRole(ADMIN, "Employee");
        admin.addInheritance(ADMIN, "ChiefAccountant", "Accountant");
        admin.addSodConstraint(ADMIN, new SodConstraint(
                "finance", SodKind.DYNAMIC, Set.of("Accountant", "FinancialController"), 2));

        ivanov = admin.createAccount(ADMIN, "ivanov", Map.of()).id();
        admin.assignRole(ADMIN, ivanov, "Accountant");
        admin.assignRole(ADMIN, ivanov, "FinancialController");
        admin.assignRole(ADMIN, ivanov, "ChiefAccountant");
        admin.assignRole(ADMIN, ivanov, "Employee");

        session = new Session("s1", ivanov, guard, CLOCK);
    }

    private AuditRecord lastRecord() {
        List<AuditRecord> records = auditLog.records();
        return records.get(records.size() - 1);
    }

    @Test
    @DisplayName("Нельзя одновременно активировать конфликтующие роли; отказ в журнале")
    void conflictingActivationDenied() {
        session.activateRole("Accountant");

        RoleActivationDeniedException error = assertThrows(RoleActivationDeniedException.class,
                () -> session.activateRole("FinancialController"));

        assertEquals("SOD_CONFLICT", error.reasonCode());
        assertEquals(Set.of("Accountant"), session.activeRoles());
        assertEquals(new AuditRecord(NOW, AuditEventType.ROLE_ACTIVATION_DENIED, "account:" + ivanov,
                "role:FinancialController", "activate", "DENIED:SOD_CONFLICT"), lastRecord());
    }

    @Test
    @DisplayName("После деактивации конфликтующей роли другую можно активировать (замещение)")
    void activationAllowedAfterDeactivation() {
        session.activateRole("Accountant");
        session.deactivateRole("Accountant");

        session.activateRole("FinancialController");

        assertEquals(Set.of("FinancialController"), session.activeRoles());
    }

    @Test
    @DisplayName("DSD учитывает наследование — «Главный бухгалтер» содержит «Бухгалтера»")
    void conflictThroughInheritance() {
        session.activateRole("FinancialController");

        assertThrows(RoleActivationDeniedException.class, () -> session.activateRole("ChiefAccountant"));
    }

    @Test
    @DisplayName("Роли вне ограничения активируются вместе с конфликтующей")
    void unrelatedRoleAllowed() {
        session.activateRole("Accountant");
        session.activateRole("Employee");

        assertEquals(Set.of("Accountant", "Employee"), session.activeRoles());
    }

    @Test
    @DisplayName("Активировать можно только назначенную роль; актуальные назначения берутся из хранилища")
    void onlyAssignedRole() {
        admin.revokeRole(ADMIN, ivanov, "Employee");

        RoleActivationDeniedException error = assertThrows(RoleActivationDeniedException.class,
                () -> session.activateRole("Employee"));

        assertEquals("NOT_ASSIGNED", error.reasonCode());
        assertEquals("DENIED:NOT_ASSIGNED", lastRecord().result());
    }

    @Test
    @DisplayName("Заблокированная учетная запись не может активировать роли")
    void blockedAccountDenied() {
        admin.blockAccount(ADMIN, ivanov);

        RoleActivationDeniedException error = assertThrows(RoleActivationDeniedException.class,
                () -> session.activateRole("Employee"));

        assertEquals("ACCOUNT_INACTIVE", error.reasonCode());
    }

    @Test
    @DisplayName("Удаленная учетная запись не может активировать роли")
    void deletedAccountDenied() {
        admin.deleteAccount(ADMIN, ivanov);

        RoleActivationDeniedException error = assertThrows(RoleActivationDeniedException.class,
                () -> session.activateRole("Employee"));

        assertEquals("ACCOUNT_INACTIVE", error.reasonCode());
    }

    @Test
    @DisplayName("Статическое ограничение на активацию не влияет — оно действует при назначении")
    void staticConstraintIgnoredOnActivation() {
        sodConstraints.save(new SodConstraint(
                "static-pair", SodKind.STATIC, Set.of("Employee", "Accountant"), 2));

        session.activateRole("Employee");
        session.activateRole("Accountant");

        assertEquals(Set.of("Employee", "Accountant"), session.activeRoles());
    }
}
