package ru.cxlab.access.core.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.admin.DefaultAccessAdministration;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.memory.InMemoryAccountRepository;
import ru.cxlab.access.core.memory.InMemoryAttributeRuleRepository;
import ru.cxlab.access.core.memory.InMemoryAuditLog;
import ru.cxlab.access.core.memory.InMemoryRoleAssignmentRepository;
import ru.cxlab.access.core.memory.InMemoryRoleRepository;
import ru.cxlab.access.core.memory.InMemorySodConstraintRepository;
import ru.cxlab.access.core.rbac.DefaultRoleActivationGuard;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.Role;
import ru.cxlab.access.core.rbac.RoleRepository;
import ru.cxlab.access.core.rbac.SodConstraint;
import ru.cxlab.access.core.rbac.SodKind;
import ru.cxlab.access.token.session.Session;

class DefaultPolicyDecisionPointTest {

    private static final String ADMIN = "admin:1";
    private static final Instant NOW = Instant.parse("2026-11-25T12:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    private final InMemoryAccountRepository accounts = new InMemoryAccountRepository();
    private final InMemoryRoleRepository roles = new InMemoryRoleRepository();
    private final InMemoryRoleAssignmentRepository assignments = new InMemoryRoleAssignmentRepository();
    private final InMemorySodConstraintRepository sodConstraints = new InMemorySodConstraintRepository();
    private final InMemoryAttributeRuleRepository rules = new InMemoryAttributeRuleRepository();
    private final InMemoryAuditLog auditLog = new InMemoryAuditLog();
    private final DefaultAccessAdministration admin = new DefaultAccessAdministration(
            accounts, roles, assignments, sodConstraints, rules, auditLog, CLOCK);
    private final DefaultRoleActivationGuard guard = new DefaultRoleActivationGuard(
            accounts, roles, assignments, sodConstraints, auditLog, CLOCK);
    private final DefaultPolicyDecisionPoint pdp = new DefaultPolicyDecisionPoint(
            accounts, roles, assignments, sodConstraints, rules, auditLog, CLOCK);

    private String ivanov;
    private Session session;

    @BeforeEach
    void setUp() {
        admin.createRole(ADMIN, "Employee");
        admin.grantPermission(ADMIN, "Employee", new Permission("request", "read"));
        admin.grantPermission(ADMIN, "Employee", new Permission("request", "update"));
        admin.createRole(ADMIN, "Manager");
        admin.grantPermission(ADMIN, "Manager", new Permission("request", "approve"));
        admin.addInheritance(ADMIN, "Manager", "Employee");
        admin.createRole(ADMIN, "Accountant");
        admin.grantPermission(ADMIN, "Accountant", new Permission("payment", "create"));
        admin.createRole(ADMIN, "FinancialController");
        admin.grantPermission(ADMIN, "FinancialController", new Permission("payment", "approve"));

        ivanov = admin.createAccount(ADMIN, "ivanov", Map.of()).id();
        session = new Session("s1", ivanov, guard, CLOCK);
    }

    private Decision decide(String resourceType, String id, String operation) {
        return pdp.decide(AccessRequest.of(session, Resource.of(resourceType, id), operation));
    }

    private AuditRecord lastRecord() {
        List<AuditRecord> records = auditLog.records();
        return records.get(records.size() - 1);
    }

    @Test
    @DisplayName("Доступ разрешен, если у активной роли есть разрешение; решение в журнале")
    void permittedByActiveRole() {
        admin.assignRole(ADMIN, ivanov, "Employee");
        session.activateRole("Employee");

        Decision decision = decide("request", "17", "update");

        assertTrue(decision.permitted());
        assertEquals(new AuditRecord(NOW, AuditEventType.ACCESS_DECISION, "account:" + ivanov,
                "request:17", "update", "PERMITTED"), lastRecord());
    }

    @Test
    @DisplayName("Право младшей роли действует у старшей")
    void inheritedPermission() {
        admin.assignRole(ADMIN, ivanov, "Manager");
        session.activateRole("Manager");

        assertTrue(decide("request", "17", "read").permitted());
        assertTrue(decide("request", "17", "approve").permitted());
    }

    @Test
    @DisplayName("Запрет, если ни одна активная роль не дает разрешения; причина в журнале")
    void deniedWithoutPermission() {
        admin.assignRole(ADMIN, ivanov, "Employee");
        session.activateRole("Employee");

        Decision decision = decide("request", "17", "approve");

        assertEquals(Decision.deny(DecisionReason.NO_PERMISSION), decision);
        assertEquals("DENIED:NO_PERMISSION", lastRecord().result());
    }

    @Test
    @DisplayName("Назначенная, но не активированная роль прав не дает")
    void assignedButNotActivated() {
        admin.assignRole(ADMIN, ivanov, "Employee");

        assertEquals(DecisionReason.NO_PERMISSION, decide("request", "17", "read").reason());
    }

    @Test
    @DisplayName("Роль, отозванная после активации, перестает действовать сразу")
    void revokedAfterActivation() {
        admin.assignRole(ADMIN, ivanov, "Employee");
        session.activateRole("Employee");
        admin.revokeRole(ADMIN, ivanov, "Employee");

        assertEquals(DecisionReason.NO_PERMISSION, decide("request", "17", "read").reason());
    }

    @Test
    @DisplayName("Заблокированная учетная запись получает отказ даже с активной ролью")
    void blockedAccountDenied() {
        admin.assignRole(ADMIN, ivanov, "Employee");
        session.activateRole("Employee");
        admin.blockAccount(ADMIN, ivanov);

        assertEquals(DecisionReason.ACCOUNT_INACTIVE, decide("request", "17", "read").reason());
    }

    @Test
    @DisplayName("Если активные роли нарушают DSD (ограничение добавлено позже), — запрет SOD_CONFLICT")
    void dynamicSodRecheckedOnDecision() {
        admin.assignRole(ADMIN, ivanov, "Accountant");
        admin.assignRole(ADMIN, ivanov, "FinancialController");
        session.activateRole("Accountant");
        session.activateRole("FinancialController");
        admin.addSodConstraint(ADMIN, new SodConstraint(
                "finance", SodKind.DYNAMIC, Set.of("Accountant", "FinancialController"), 2));

        assertEquals(DecisionReason.SOD_CONFLICT, decide("payment", "5", "approve").reason());
    }

    @Test
    @DisplayName("Исключение при вычислении (сбой хранилища) — запрет EVALUATION_ERROR")
    void evaluationErrorDenied() {
        admin.assignRole(ADMIN, ivanov, "Employee");
        session.activateRole("Employee");
        DefaultPolicyDecisionPoint brokenPdp = new DefaultPolicyDecisionPoint(
                accounts, new FailingRoleRepository(), assignments, sodConstraints, rules, auditLog, CLOCK);

        Decision decision = brokenPdp.decide(AccessRequest.of(session, Resource.of("request", "17"), "read"));

        assertEquals(Decision.deny(DecisionReason.EVALUATION_ERROR), decision);
        assertEquals("DENIED:EVALUATION_ERROR", lastRecord().result());
    }

    @Test
    @DisplayName("Если решение не удалось записать в журнал, разрешение превращается в отказ")
    void auditFailureTurnsPermitIntoDeny() {
        admin.assignRole(ADMIN, ivanov, "Employee");
        session.activateRole("Employee");
        DefaultPolicyDecisionPoint pdpWithBrokenLog = new DefaultPolicyDecisionPoint(
                accounts, roles, assignments, sodConstraints, rules, new FailingAuditLog(), CLOCK);

        Decision decision = pdpWithBrokenLog.decide(
                AccessRequest.of(session, Resource.of("request", "17"), "read"));

        assertFalse(decision.permitted());
        assertEquals(DecisionReason.EVALUATION_ERROR, decision.reason());
    }

    @Test
    @DisplayName("Запрос null — запрет, событие все равно регистрируется")
    void nullRequestDenied() {
        Decision decision = pdp.decide(null);

        assertEquals(DecisionReason.EVALUATION_ERROR, decision.reason());
        assertEquals(new AuditRecord(NOW, AuditEventType.ACCESS_DECISION, "unknown", "unknown", "unknown",
                "DENIED:EVALUATION_ERROR"), lastRecord());
    }

    @Test
    @DisplayName("Операция без конкретного объекта записывается в журнал как «тип:*»")
    void requestWithoutResourceId() {
        admin.grantPermission(ADMIN, "Employee", new Permission("request", "create"));
        admin.assignRole(ADMIN, ivanov, "Employee");
        session.activateRole("Employee");

        assertTrue(pdp.decide(AccessRequest.of(session, Resource.ofType("request"), "create")).permitted());
        assertEquals("request:*", lastRecord().object());
    }

    @Test
    @DisplayName("Каждое решение — и разрешение, и отказ — регистрируется")
    void everyDecisionIsLogged() {
        admin.assignRole(ADMIN, ivanov, "Employee");
        session.activateRole("Employee");
        int before = auditLog.records().size();

        decide("request", "1", "read");
        decide("request", "2", "approve");
        decide("payment", "3", "create");

        List<AuditRecord> decisions = auditLog.records().subList(before, auditLog.records().size());
        assertEquals(List.of("PERMITTED", "DENIED:NO_PERMISSION", "DENIED:NO_PERMISSION"),
                decisions.stream().map(AuditRecord::result).toList());
    }

    private static final class FailingRoleRepository implements RoleRepository {

        @Override
        public void save(Role role) {
            throw new IllegalStateException("storage unavailable");
        }

        @Override
        public Optional<Role> findByName(String name) {
            throw new IllegalStateException("storage unavailable");
        }

        @Override
        public Collection<Role> findAll() {
            throw new IllegalStateException("storage unavailable");
        }
    }

    private static final class FailingAuditLog implements AuditLog {

        @Override
        public void append(AuditRecord record) {
            throw new IllegalStateException("audit storage unavailable");
        }

        @Override
        public List<AuditRecord> records() {
            return List.of();
        }
    }
}
