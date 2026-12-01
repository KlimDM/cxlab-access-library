package ru.cxlab.access.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;
import java.util.Set;
import javax.sql.DataSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.AccessControl;
import ru.cxlab.access.core.admin.PolicyFile;
import ru.cxlab.access.core.audit.IntegrityProblem;
import ru.cxlab.access.core.audit.IntegrityReport;
import ru.cxlab.access.core.exception.AuthenticationFailedException;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.crypto.keystore.MasterKeyStore;
import ru.cxlab.access.token.session.Session;

class JdbcAccessControlScenarioTest {

    private static final String PASSWORD = "Spring-Rain-42";
    private static final String POLICY = """
            [roles]
            Employee   = vacation:create, vacation:read
            Manager    = vacation:approve
            HrClerk    = order:register
            Accountant = payment:accrue
            [inherits]
            Manager = Employee
            [sod]
            hr-payments = STATIC 2: HrClerk, Accountant
            [users]
            ivanov  = Employee | department=finance, manager=sidorov
            sidorov = Manager  | department=finance
            """;

    private final DataSource dataSource = TestDatabases.h2();
    private final CryptoServices crypto = CryptoServices.create(
            CryptoSettings.defaults().withPasswordHashing(1024, 1, 1, 1000));
    private final MasterKeyStore keys = crypto.ephemeralMasterKeyStore();

    private AccessControl start() {
        JdbcSchema.create(dataSource);
        return AccessControl.builder()
                .crypto(crypto)
                .masterKeyStore(keys)
                .accounts(new JdbcAccountRepository(dataSource))
                .roles(new JdbcRoleRepository(dataSource))
                .assignments(new JdbcRoleAssignmentRepository(dataSource))
                .sodConstraints(new JdbcSodConstraintRepository(dataSource))
                .tokenStore(new JdbcTokenStore(dataSource, java.time.Clock.systemUTC()))
                .auditTrail(new JdbcAuditTrailStore(dataSource))
                .build();
    }

    @Test
    @DisplayName("Политика, пароли, роли и журнал в БД переживают перезапуск приложения")
    void survivesRestart() {
        AccessControl first = start();
        Map<String, String> ids = PolicyFile.parse(POLICY).applyTo(first.administration(), "system:policy-file");
        first.passwords().setPassword("system", ids.get("ivanov"), PASSWORD.toCharArray());
        first.login("ivanov", PASSWORD.toCharArray(), "10.0.0.1");

        AccessControl second = start();
        Session session = second.authenticate(second.login("ivanov", PASSWORD.toCharArray(), "10.0.0.1").token());

        assertEquals(Set.of("Employee"), session.activeRoles());
        assertTrue(second.decisionPoint().decide(second.request((type, id) -> Map.of(), session, "vacation", null,
                "create")).permitted());
        assertFalse(second.decisionPoint().decide(second.request((type, id) -> Map.of(), session, "vacation", null,
                "approve")).permitted());
        assertTrue(second.verifyAuditLog("account:secadmin").intact(), "цепочка продолжается после перезапуска");
    }

    @Test
    @DisplayName("SSD действует на данных из БД")
    void staticSodOnDatabase() {
        AccessControl ac = start();
        PolicyFile.parse(POLICY).applyTo(ac.administration(), "system:policy-file");
        String id = ac.administration().createAccount("system", "petrov", Map.of()).id();
        ac.administration().assignRole("system", id, "HrClerk");

        assertThrows(ru.cxlab.access.core.exception.SodConflictException.class,
                () -> ac.administration().assignRole("system", id, "Accountant"));
    }

    @Test
    @DisplayName("Блокировка в БД — вход запрещен, токен отозван")
    void blockingOnDatabase() {
        AccessControl ac = start();
        Map<String, String> ids = PolicyFile.parse(POLICY).applyTo(ac.administration(), "system:policy-file");
        ac.passwords().setPassword("system", ids.get("ivanov"), PASSWORD.toCharArray());
        String token = ac.login("ivanov", PASSWORD.toCharArray(), "10.0.0.1").token();

        ac.administration().blockAccount("account:admin", ids.get("ivanov"));

        assertThrows(ru.cxlab.access.token.exception.InvalidTokenException.class, () -> ac.authenticate(token));
        assertThrows(AuthenticationFailedException.class,
                () -> ac.login("ivanov", PASSWORD.toCharArray(), "10.0.0.1"));
    }

    @Test
    @DisplayName("Изменение записи журнала прямо в БД обнаруживается с номером записи")
    void modifiedRowInDatabaseDetected() throws SQLException {
        AccessControl ac = start();
        PolicyFile.parse(POLICY).applyTo(ac.administration(), "system:policy-file");

        execute("UPDATE cx_audit_entry SET subject = 'account:nobody' WHERE seq_no = 3");
        IntegrityReport report = ac.verifyAuditLog("account:secadmin");

        assertEquals(IntegrityProblem.MAC_MISMATCH, report.problem());
        assertEquals(3, report.firstBrokenSequence());
    }

    @Test
    @DisplayName("Удаление записи из середины журнала прямо в БД обнаруживается")
    void deletedRowInDatabaseDetected() throws SQLException {
        AccessControl ac = start();
        PolicyFile.parse(POLICY).applyTo(ac.administration(), "system:policy-file");

        execute("DELETE FROM cx_audit_entry WHERE seq_no = 3");

        assertEquals(IntegrityProblem.SEQUENCE_BROKEN, ac.verifyAuditLog("account:secadmin").problem());
    }

    private void execute(String sql) throws SQLException {
        try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
            statement.executeUpdate(sql);
        }
    }
}
