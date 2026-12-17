package ru.cxlab.access.core.admin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import ru.cxlab.access.core.rbac.SodConstraint;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountState;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.exception.InvalidLoginException;
import ru.cxlab.access.core.exception.UnknownAccountException;
import ru.cxlab.access.core.exception.UnknownRoleException;
import ru.cxlab.access.core.memory.InMemoryAccountRepository;
import ru.cxlab.access.core.memory.InMemoryAttributeRuleRepository;
import ru.cxlab.access.core.memory.InMemoryAuditLog;
import ru.cxlab.access.core.memory.InMemoryRoleAssignmentRepository;
import ru.cxlab.access.core.memory.InMemoryRoleRepository;
import ru.cxlab.access.core.memory.InMemorySodConstraintRepository;
import ru.cxlab.access.core.exception.DuplicateLoginException;
import ru.cxlab.access.core.exception.DuplicateRoleException;
import ru.cxlab.access.core.exception.HierarchyCycleException;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.Role;

class DefaultAccessAdministrationTest {

    private static final String ADMIN = "admin:1";
    private static final Instant NOW = Instant.parse("2026-11-22T10:00:00Z");
    private static final Permission READ_REQUEST = new Permission("request", "read");

    private final InMemoryAccountRepository accounts = new InMemoryAccountRepository();
    private final InMemoryRoleRepository roles = new InMemoryRoleRepository();
    private final InMemoryRoleAssignmentRepository assignments = new InMemoryRoleAssignmentRepository();
    private final InMemoryAuditLog auditLog = new InMemoryAuditLog();
    private final DefaultAccessAdministration admin = new DefaultAccessAdministration(
            accounts, roles, assignments, new InMemorySodConstraintRepository(),
            new InMemoryAttributeRuleRepository(), auditLog,
            Clock.fixed(NOW, ZoneOffset.UTC));

    private AuditRecord lastRecord() {
        List<AuditRecord> records = auditLog.records();
        return records.get(records.size() - 1);
    }

    @Test
    @DisplayName("Администратор создает учетную запись")
    void createAccount() {
        Account account = admin.createAccount(ADMIN, "ivanov", Map.of("department", "finance"));

        assertEquals(account, accounts.findById(account.id()).orElseThrow());
        assertEquals(AccountState.ACTIVE, account.state());
        assertEquals(Map.of("department", "finance"), account.attributes());
        assertEquals(new AuditRecord(NOW, AuditEventType.ACCOUNT_CREATED, ADMIN,
                "account:" + account.id(), "create", "SUCCESS"), lastRecord());
    }

    @Test
    @DisplayName("Логин хранится как задан, а уникален без учета регистра; отказ пишется в журнал")
    void duplicateLoginRejectedCaseInsensitive() {
        Account account = admin.createAccount(ADMIN, "DSKlimenko", Map.of());
        assertEquals("DSKlimenko", account.login());
        assertEquals(account, accounts.findByLogin("dsklimenko").orElseThrow());

        assertThrows(DuplicateLoginException.class, () -> admin.createAccount(ADMIN, "dsklimenko", Map.of()));
        assertEquals("DENIED:DUPLICATE_LOGIN", lastRecord().result());
        admin.createAccount(ADMIN, "dklimenko", Map.of());
    }

    @Test
    @DisplayName("Логин в недопустимом формате отклоняется; сам логин в журнал не попадает")
    void invalidLoginRejectedWithoutLeakingInput() {
        String forged = "evil\nSUCCESS";

        assertThrows(InvalidLoginException.class, () -> admin.createAccount(ADMIN, "ivanov2", Map.of()));
        assertThrows(InvalidLoginException.class, () -> admin.createAccount(ADMIN, "iv", Map.of()));
        assertThrows(InvalidLoginException.class, () -> admin.createAccount(ADMIN, "иванов", Map.of()));
        assertThrows(InvalidLoginException.class, () -> admin.createAccount(ADMIN, forged, Map.of()));

        assertEquals(new AuditRecord(NOW, AuditEventType.ACCOUNT_CREATED, ADMIN,
                "login:<invalid>", "create", "DENIED:INVALID_LOGIN"), lastRecord());
        assertTrue(accounts.findByLogin("ivanov").isEmpty());
    }

    @Test
    @DisplayName("Администратор меняет атрибуты; в журнале только имена изменившихся атрибутов")
    void updateAccountAttributes() {
        Account account = admin.createAccount(ADMIN, "ivanov",
                Map.of("department", "finance", "position", "accountant", "city", "Moscow"));

        admin.updateAccountAttributes(ADMIN, account.id(),
                Map.of("department", "it", "position", "accountant", "floor", "3"));

        assertEquals(Map.of("department", "it", "position", "accountant", "floor", "3"),
                accounts.findById(account.id()).orElseThrow().attributes());
        assertEquals(new AuditRecord(NOW, AuditEventType.ACCOUNT_CHANGED, ADMIN,
                "account:" + account.id(), "attributes(city,department,floor)", "SUCCESS"), lastRecord());
        String logged = lastRecord().toString();
        assertTrue(!logged.contains("Moscow") && !logged.contains("finance"),
                "значения атрибутов в журнал не попадают");
    }

    @Test
    @DisplayName("Изменение атрибутов несуществующей учетной записи отклоняется")
    void updateAttributesOfUnknownAccountRejected() {
        assertThrows(UnknownAccountException.class,
                () -> admin.updateAccountAttributes(ADMIN, "missing", Map.of("department", "it")));
        assertEquals("DENIED:UNKNOWN_ACCOUNT", lastRecord().result());
    }

    @Test
    @DisplayName("Администратор блокирует учетную запись")
    void blockAccount() {
        Account account = admin.createAccount(ADMIN, "ivanov", Map.of());

        admin.blockAccount(ADMIN, account.id());

        assertEquals(AccountState.BLOCKED, accounts.findById(account.id()).orElseThrow().state());
        assertEquals(AuditEventType.ACCOUNT_BLOCKED, lastRecord().type());
        assertEquals("SUCCESS", lastRecord().result());
    }

    @Test
    @DisplayName("Администратор удаляет учетную запись; назначения ролей удаляются вместе с ней")
    void deleteAccountRemovesAssignments() {
        Account account = admin.createAccount(ADMIN, "ivanov", Map.of());
        admin.createRole(ADMIN, "Employee");
        admin.assignRole(ADMIN, account.id(), "Employee");

        admin.deleteAccount(ADMIN, account.id());

        assertTrue(accounts.findById(account.id()).isEmpty());
        assertEquals(Set.of(), assignments.rolesOf(account.id()));
        assertEquals(AuditEventType.ACCOUNT_DELETED, lastRecord().type());
    }

    @Test
    @DisplayName("Операции с несуществующей учетной записью отклоняются и пишутся в журнал")
    void unknownAccountRejected() {
        assertThrows(UnknownAccountException.class, () -> admin.blockAccount(ADMIN, "missing"));
        assertEquals("DENIED:UNKNOWN_ACCOUNT", lastRecord().result());
        assertThrows(UnknownAccountException.class, () -> admin.deleteAccount(ADMIN, "missing"));
        assertThrows(UnknownAccountException.class, () -> admin.assignedRoles("missing"));
    }

    @Test
    @DisplayName("Администратор создает роль и выдает ей разрешения")
    void createRoleAndGrant() {
        admin.createRole(ADMIN, "Employee");
        admin.grantPermission(ADMIN, "Employee", READ_REQUEST);

        Role role = roles.findByName("Employee").orElseThrow();
        assertEquals(Set.of(READ_REQUEST), role.permissions());
        assertEquals(new AuditRecord(NOW, AuditEventType.ROLE_CHANGED, ADMIN,
                "role:Employee", "grant(request:read)", "SUCCESS"), lastRecord());

        admin.revokePermission(ADMIN, "Employee", READ_REQUEST);
        assertEquals(Set.of(), role.permissions());
    }

    @Test
    @DisplayName("Роль с существующим именем не создается повторно")
    void duplicateRoleRejected() {
        admin.createRole(ADMIN, "Employee");

        assertThrows(DuplicateRoleException.class, () -> admin.createRole(ADMIN, "Employee"));
        assertEquals("DENIED:DUPLICATE_ROLE", lastRecord().result());
    }

    @Test
    @DisplayName("Администратор настраивает наследование ролей")
    void inheritance() {
        admin.createRole(ADMIN, "Employee");
        admin.createRole(ADMIN, "Manager");
        admin.grantPermission(ADMIN, "Employee", READ_REQUEST);

        admin.addInheritance(ADMIN, "Manager", "Employee");
        assertTrue(roles.findByName("Manager").orElseThrow().effectivePermissions().contains(READ_REQUEST));

        admin.removeInheritance(ADMIN, "Manager", "Employee");
        assertEquals(Set.of(), roles.findByName("Manager").orElseThrow().effectivePermissions());
    }

    @Test
    @DisplayName("Цикл в иерархии отклоняется и пишется в журнал")
    void cycleRejectedAndLogged() {
        admin.createRole(ADMIN, "A");
        admin.createRole(ADMIN, "B");
        admin.addInheritance(ADMIN, "A", "B");

        assertThrows(HierarchyCycleException.class, () -> admin.addInheritance(ADMIN, "B", "A"));
        assertEquals(new AuditRecord(NOW, AuditEventType.ROLE_CHANGED, ADMIN,
                "role:B", "inherit(A)", "DENIED:HIERARCHY_CYCLE"), lastRecord());
    }

    @Test
    @DisplayName("Операции с несуществующей ролью отклоняются")
    void unknownRoleRejected() {
        admin.createRole(ADMIN, "Employee");

        assertThrows(UnknownRoleException.class, () -> admin.grantPermission(ADMIN, "Missing", READ_REQUEST));
        assertThrows(UnknownRoleException.class, () -> admin.addInheritance(ADMIN, "Employee", "Missing"));
        assertEquals("DENIED:UNKNOWN_ROLE", lastRecord().result());
    }

    @Test
    @DisplayName("Администратор назначает и отзывает роли")
    void assignAndRevokeRole() {
        Account account = admin.createAccount(ADMIN, "ivanov", Map.of());
        admin.createRole(ADMIN, "Employee");
        admin.createRole(ADMIN, "Accountant");

        admin.assignRole(ADMIN, account.id(), "Employee");
        admin.assignRole(ADMIN, account.id(), "Accountant");
        assertEquals(Set.of("Employee", "Accountant"), admin.assignedRoles(account.id()));
        assertEquals(new AuditRecord(NOW, AuditEventType.ROLE_ASSIGNED, ADMIN,
                "account:" + account.id(), "assign(Accountant)", "SUCCESS"), lastRecord());

        admin.revokeRole(ADMIN, account.id(), "Employee");
        assertEquals(Set.of("Accountant"), admin.assignedRoles(account.id()));
        assertEquals(AuditEventType.ROLE_REVOKED, lastRecord().type());
    }

    @Test
    @DisplayName("Нельзя назначить несуществующую роль; назначение не создается")
    void assignUnknownRoleRejected() {
        Account account = admin.createAccount(ADMIN, "ivanov", Map.of());

        assertThrows(UnknownRoleException.class, () -> admin.assignRole(ADMIN, account.id(), "Missing"));
        assertEquals(Set.of(), admin.assignedRoles(account.id()));
        assertEquals("DENIED:UNKNOWN_ROLE", lastRecord().result());
    }

    @Test
    @DisplayName("Каждая изменяющая операция регистрируется в журнале")
    void everyOperationIsLogged() {
        Account account = admin.createAccount(ADMIN, "ivanov", Map.of());
        admin.updateAccountAttributes(ADMIN, account.id(), Map.of("department", "it"));
        admin.createRole(ADMIN, "Employee");
        admin.createRole(ADMIN, "Manager");
        admin.grantPermission(ADMIN, "Employee", READ_REQUEST);
        admin.revokePermission(ADMIN, "Employee", READ_REQUEST);
        admin.addInheritance(ADMIN, "Manager", "Employee");
        admin.removeInheritance(ADMIN, "Manager", "Employee");
        admin.assignRole(ADMIN, account.id(), "Employee");
        admin.revokeRole(ADMIN, account.id(), "Employee");
        admin.blockAccount(ADMIN, account.id());
        admin.deleteAccount(ADMIN, account.id());

        assertEquals(12, auditLog.records().size());
        assertTrue(auditLog.records().stream().allMatch(r -> r.subject().equals(ADMIN)));
    }

    @Test
    @DisplayName("Пустой идентификатор администратора отклоняется")
    void blankActorRejected() {
        assertThrows(IllegalArgumentException.class, () -> admin.createRole(" ", "Employee"));
        assertThrows(NullPointerException.class, () -> admin.createAccount(null, "ivanov", Map.of()));
    }

    @Test
    @DisplayName("Административный API отдает списки учетных записей, ролей и ограничений на конфликтующие роли")
    void listsForAdministration() {
        admin.createRole(ADMIN, "Accountant");
        admin.createRole(ADMIN, "Auditor");
        admin.addSodConstraint(ADMIN, new SodConstraint("audit", Set.of("Accountant", "Auditor")));
        admin.createAccount(ADMIN, "sidorov", Map.of());
        admin.createAccount(ADMIN, "ivanov", Map.of());

        assertEquals(List.of("ivanov", "sidorov"), admin.accounts().stream().map(Account::login).toList());
        assertEquals(Set.of("Accountant", "Auditor"),
                admin.roles().stream().map(Role::name).collect(java.util.stream.Collectors.toSet()));
        assertEquals(List.of("audit"), admin.sodConstraints().stream().map(SodConstraint::name).toList());
    }}
