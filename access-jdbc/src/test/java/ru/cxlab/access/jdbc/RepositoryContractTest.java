package ru.cxlab.access.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountState;
import ru.cxlab.access.core.audit.AuditEntry;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.Role;
import ru.cxlab.access.core.rbac.SodConstraint;
import ru.cxlab.access.token.AccessToken;

abstract class RepositoryContractTest {

    private static final String[] TABLES = {"cx_audit_entry", "cx_token", "cx_sod_role",
        "cx_sod_constraint", "cx_role_assignment", "cx_role_inheritance", "cx_role_permission", "cx_role",
        "cx_account_attribute", "cx_account"};

    private DataSource dataSource;

    protected abstract DataSource createDataSource();

    @BeforeEach
    void cleanDatabase() throws SQLException {
        dataSource = createDataSource();
        JdbcSchema.create(dataSource);
        try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
            for (String table : TABLES) {
                statement.executeUpdate("DELETE FROM " + table);
            }
        }
    }

    @Test
    @DisplayName("Учетная запись — атрибуты, хеш пароля, блокировка; поиск логина без учета регистра")
    void accounts() {
        JdbcAccountRepository accounts = new JdbcAccountRepository(dataSource);
        Account account = new Account("a-1", "DSKlimenko", Map.of("department", "finance"));
        accounts.save(account);
        account.changePasswordHash("$argon2id$v=19$m=1024,t=1,p=1$c2FsdA$aGFzaA");
        account.changeAttributes(Map.of("department", "sales", "manager", "sidorov"));
        account.block();
        accounts.save(account);

        Account loaded = accounts.findByLogin("dsklimenko").orElseThrow();

        assertEquals("DSKlimenko", loaded.login());
        assertEquals(Map.of("department", "sales", "manager", "sidorov"), loaded.attributes());
        assertEquals("$argon2id$v=19$m=1024,t=1,p=1$c2FsdA$aGFzaA", loaded.passwordHash().orElseThrow());
        assertEquals(AccountState.BLOCKED, loaded.state());
        accounts.save(new Account("a-2", "ivanov", Map.of("department", "finance")));
        assertEquals(List.of("DSKlimenko", "ivanov"), accounts.findAll().stream().map(Account::login).toList(),
                "все учетные записи по логину");
        assertEquals(Map.of("department", "finance"), accounts.findAll().get(1).attributes());
        accounts.delete("a-2");
        accounts.delete("a-1");
        assertTrue(accounts.findById("a-1").isEmpty());
    }

    @Test
    @DisplayName("Роли с разрешениями и иерархией восстанавливаются целиком")
    void rolesAndAssignments() {
        JdbcRoleRepository roles = new JdbcRoleRepository(dataSource);
        Role employee = new Role("Employee");
        employee.grant(new Permission("vacation", "create"));
        Role manager = new Role("Manager");
        manager.grant(new Permission("vacation", "approve"));
        roles.save(employee);
        roles.save(manager);
        manager.inherit(employee);
        roles.save(manager);

        Role loaded = roles.findByName("Manager").orElseThrow();

        assertEquals(Set.of(new Permission("vacation", "create"), new Permission("vacation", "approve")),
                loaded.effectivePermissions());
        assertEquals(2, roles.findAll().size());

        new JdbcAccountRepository(dataSource).save(new Account("a-1", "ivanov", Map.of()));
        JdbcRoleAssignmentRepository assignments = new JdbcRoleAssignmentRepository(dataSource);
        assignments.assign("a-1", "Employee");
        assignments.assign("a-1", "Employee");
        assignments.assign("a-1", "Manager");
        assignments.revoke("a-1", "Manager");
        assertEquals(Set.of("Employee"), assignments.rolesOf("a-1"));
        assertEquals(Map.of("a-1", Set.of("Employee")), assignments.findAll());
        assignments.revokeAll("a-1");
        assertTrue(assignments.rolesOf("a-1").isEmpty());
    }

    @Test
    @DisplayName("Ограничения разделения обязанностей")
    void sodConstraints() {
        JdbcSodConstraintRepository sod = new JdbcSodConstraintRepository(dataSource);
        sod.save(new SodConstraint("payments", Set.of("Accountant", "Controller")));
        sod.save(new SodConstraint("audit", Set.of("Accountant", "Auditor")));

        assertEquals(Set.of("Accountant", "Auditor"), sod.findByName("audit").orElseThrow().roles());
        assertEquals(Set.of("Accountant", "Controller"), sod.findByName("payments").orElseThrow().roles());
        sod.delete("audit");
        assertEquals(1, sod.findAll().size());
    }

    @Test
    @DisplayName("Отозванные токены хранятся в БД")
    void tokens() {
        JdbcTokenStore tokens = new JdbcTokenStore(dataSource, Clock.systemUTC());
        Instant now = Instant.now();
        tokens.recordIssued(new AccessToken("t-1", "s-1", "a-1", Set.of(), now, now.plusSeconds(900), "k"));
        tokens.recordIssued(new AccessToken("t-2", "s-1", "a-1", Set.of(), now, now.plusSeconds(900), "k"));
        tokens.recordIssued(new AccessToken("t-3", "s-2", "a-2", Set.of(), now, now.plusSeconds(900), "k"));

        tokens.revoke("t-1");
        assertTrue(tokens.isRevoked("t-1"));
        assertFalse(tokens.isRevoked("t-2"));
        assertEquals(1, tokens.revokeAllForSession("s-1"));
        assertEquals(1, tokens.revokeAllForAccount("a-2"));
        assertTrue(tokens.isRevoked("t-3"));
        tokens.revoke("unknown");
        assertTrue(tokens.isRevoked("unknown"));
    }

    @Test
    @DisplayName("Элементы журнала сохраняются без потери точности времени")
    void auditTrail() {
        JdbcAuditTrailStore trail = new JdbcAuditTrailStore(dataSource);
        Instant precise = Instant.parse("2026-11-26T10:15:30.123456789Z");
        AuditRecord record = new AuditRecord(precise, AuditEventType.ACCESS_DECISION, "account:a-1",
                "vacation:v-1", "update", "PERMITTED");
        trail.append(new AuditEntry(1, record, new byte[] {1, 2, 3}));
        trail.append(new AuditEntry(2, record, new byte[] {4, 5, 6}));

        assertEquals(2, trail.entries().size());
        assertEquals(precise, trail.entries().get(0).record().time(), "наносекунды важны для MAC");
        assertEquals(2, trail.last().orElseThrow().sequence());
    }
}
