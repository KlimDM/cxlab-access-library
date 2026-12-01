package ru.cxlab.access.core.admin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.exception.DuplicateSodConstraintException;
import ru.cxlab.access.core.exception.SodConflictException;
import ru.cxlab.access.core.exception.UnknownRoleException;
import ru.cxlab.access.core.exception.UnknownSodConstraintException;
import ru.cxlab.access.core.memory.InMemoryAccountRepository;
import ru.cxlab.access.core.memory.InMemoryAttributeRuleRepository;
import ru.cxlab.access.core.memory.InMemoryAuditLog;
import ru.cxlab.access.core.memory.InMemoryRoleAssignmentRepository;
import ru.cxlab.access.core.memory.InMemoryRoleRepository;
import ru.cxlab.access.core.memory.InMemorySodConstraintRepository;
import ru.cxlab.access.core.rbac.SodConstraint;
import ru.cxlab.access.core.rbac.SodKind;

class StaticSodAdministrationTest {

    private static final String ADMIN = "admin:1";
    private static final Instant NOW = Instant.parse("2026-11-24T10:00:00Z");

    private final InMemoryRoleRepository roles = new InMemoryRoleRepository();
    private final InMemoryRoleAssignmentRepository assignments = new InMemoryRoleAssignmentRepository();
    private final InMemorySodConstraintRepository sodConstraints = new InMemorySodConstraintRepository();
    private final InMemoryAuditLog auditLog = new InMemoryAuditLog();
    private final DefaultAccessAdministration admin = new DefaultAccessAdministration(
            new InMemoryAccountRepository(), roles, assignments, sodConstraints,
            new InMemoryAttributeRuleRepository(), auditLog,
            Clock.fixed(NOW, ZoneOffset.UTC));

    private String ivanov;

    private static SodConstraint finance(SodKind kind) {
        return new SodConstraint("finance", kind, Set.of("Accountant", "FinancialController"), 2);
    }

    private AuditRecord lastRecord() {
        List<AuditRecord> records = auditLog.records();
        return records.get(records.size() - 1);
    }

    @BeforeEach
    void setUp() {
        admin.createRole(ADMIN, "Accountant");
        admin.createRole(ADMIN, "FinancialController");
        admin.createRole(ADMIN, "ChiefAccountant");
        admin.createRole(ADMIN, "Employee");
        ivanov = admin.createAccount(ADMIN, "ivanov", Map.of()).id();
    }

    @Test
    @DisplayName("Нельзя назначить конфликтующие роли; назначение не создается, отказ в журнале")
    void conflictingAssignmentRejected() {
        admin.addSodConstraint(ADMIN, finance(SodKind.STATIC));
        admin.assignRole(ADMIN, ivanov, "Accountant");

        assertThrows(SodConflictException.class, () -> admin.assignRole(ADMIN, ivanov, "FinancialController"));

        assertEquals(Set.of("Accountant"), admin.assignedRoles(ivanov));
        assertEquals(new AuditRecord(NOW, AuditEventType.ROLE_ASSIGNED, ADMIN,
                "account:" + ivanov, "assign(FinancialController)", "DENIED:SOD_CONFLICT"), lastRecord());
    }

    @Test
    @DisplayName("Конфликт через наследование — роль, наследующая «Бухгалтера», конфликтует с контролером")
    void conflictThroughInheritanceRejected() {
        admin.addInheritance(ADMIN, "ChiefAccountant", "Accountant");
        admin.addSodConstraint(ADMIN, finance(SodKind.STATIC));
        admin.assignRole(ADMIN, ivanov, "FinancialController");

        assertThrows(SodConflictException.class, () -> admin.assignRole(ADMIN, ivanov, "ChiefAccountant"));
    }

    @Test
    @DisplayName("Роли вне ограничения назначаются без помех")
    void unrelatedRolesAllowed() {
        admin.addSodConstraint(ADMIN, finance(SodKind.STATIC));
        admin.assignRole(ADMIN, ivanov, "Accountant");
        admin.assignRole(ADMIN, ivanov, "Employee");

        assertEquals(Set.of("Accountant", "Employee"), admin.assignedRoles(ivanov));
    }

    @Test
    @DisplayName("Динамическое ограничение не мешает назначению — оно проверяется при активации в сеансе")
    void dynamicConstraintDoesNotBlockAssignment() {
        admin.addSodConstraint(ADMIN, finance(SodKind.DYNAMIC));
        admin.assignRole(ADMIN, ivanov, "Accountant");
        admin.assignRole(ADMIN, ivanov, "FinancialController");

        assertEquals(Set.of("Accountant", "FinancialController"), admin.assignedRoles(ivanov));
    }

    @Test
    @DisplayName("Новое статическое ограничение, противоречащее существующим назначениям, отклоняется")
    void constraintContradictingAssignmentsRejected() {
        admin.assignRole(ADMIN, ivanov, "Accountant");
        admin.assignRole(ADMIN, ivanov, "FinancialController");

        assertThrows(SodConflictException.class, () -> admin.addSodConstraint(ADMIN, finance(SodKind.STATIC)));

        assertTrue(sodConstraints.findByName("finance").isEmpty());
        assertEquals("DENIED:SOD_CONFLICT", lastRecord().result());
    }

    @Test
    @DisplayName("Наследование, создающее конфликт у существующего пользователя, отклоняется и откатывается")
    void inheritanceCreatingConflictRejectedAndRolledBack() {
        admin.addSodConstraint(ADMIN, finance(SodKind.STATIC));
        admin.assignRole(ADMIN, ivanov, "ChiefAccountant");
        admin.assignRole(ADMIN, ivanov, "FinancialController");

        assertThrows(SodConflictException.class,
                () -> admin.addInheritance(ADMIN, "ChiefAccountant", "Accountant"));

        assertTrue(roles.findByName("ChiefAccountant").orElseThrow().juniors().isEmpty());
        assertEquals(new AuditRecord(NOW, AuditEventType.ROLE_CHANGED, ADMIN,
                "role:ChiefAccountant", "inherit(Accountant)", "DENIED:SOD_CONFLICT"), lastRecord());
    }

    @Test
    @DisplayName("Повторное добавление уже существующей связи наследования ничего не ломает")
    void repeatedInheritanceKeepsExistingLink() {
        admin.addInheritance(ADMIN, "ChiefAccountant", "Accountant");
        admin.addInheritance(ADMIN, "ChiefAccountant", "Accountant");

        assertEquals(1, roles.findByName("ChiefAccountant").orElseThrow().juniors().size());
    }

    @Test
    @DisplayName("Добавление и удаление ограничения пишутся в журнал; после удаления назначение разрешено")
    void addAndRemoveConstraint() {
        admin.addSodConstraint(ADMIN, finance(SodKind.STATIC));
        assertEquals(new AuditRecord(NOW, AuditEventType.SOD_CHANGED, ADMIN,
                "sod:finance", "add(STATIC)", "SUCCESS"), lastRecord());

        admin.removeSodConstraint(ADMIN, "finance");
        assertEquals(new AuditRecord(NOW, AuditEventType.SOD_CHANGED, ADMIN,
                "sod:finance", "remove", "SUCCESS"), lastRecord());

        admin.assignRole(ADMIN, ivanov, "Accountant");
        admin.assignRole(ADMIN, ivanov, "FinancialController");
        assertEquals(2, admin.assignedRoles(ivanov).size());
    }

    @Test
    @DisplayName("Ограничение с несуществующей ролью, повторное имя и удаление неизвестного отклоняются")
    void invalidConstraintOperationsRejected() {
        SodConstraint withUnknownRole = new SodConstraint(
                "bad", SodKind.STATIC, Set.of("Accountant", "Missing"), 2);
        assertThrows(UnknownRoleException.class, () -> admin.addSodConstraint(ADMIN, withUnknownRole));

        admin.addSodConstraint(ADMIN, finance(SodKind.STATIC));
        assertThrows(DuplicateSodConstraintException.class,
                () -> admin.addSodConstraint(ADMIN, finance(SodKind.DYNAMIC)));
        assertEquals("DENIED:DUPLICATE_SOD", lastRecord().result());

        assertThrows(UnknownSodConstraintException.class, () -> admin.removeSodConstraint(ADMIN, "missing"));
        assertEquals("DENIED:UNKNOWN_SOD", lastRecord().result());
    }
}
