package ru.cxlab.access.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;
import javax.sql.DataSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.AccessControl;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.config.CryptoSettings;

class JdbcStorageTest {

    private static AccessControl accessControl(JdbcStorage storage) {
        return storage.applyTo(AccessControl.builder()
                .crypto(CryptoServices.create(CryptoSettings.defaults().withPasswordHashing(1024, 1, 1, 1000))))
                .build();
    }

    private static long count(DataSource dataSource, String table) throws SQLException {
        try (Connection connection = dataSource.getConnection();
                Statement statement = connection.createStatement();
                ResultSet rows = statement.executeQuery("SELECT COUNT(*) FROM " + table)) {
            rows.next();
            return rows.getLong(1);
        }
    }

    @Test
    @DisplayName("Одним вызовом подключаются все JDBC-хранилища — ничего не остается в памяти")
    void connectsAllStores() throws SQLException {
        DataSource dataSource = TestDatabases.h2();
        AccessControl ac = accessControl(JdbcStorage.create(dataSource));

        ac.administration().createRole("system", "Employee");
        String id = ac.administration().createAccount("system", "ivanov", Map.of()).id();
        ac.administration().assignRole("system", id, "Employee");

        assertEquals(1, count(dataSource, "cx_account"));
        assertEquals(1, count(dataSource, "cx_role"));
        assertEquals(1, count(dataSource, "cx_role_assignment"));
        assertTrue(count(dataSource, "cx_audit_entry") >= 3, "журнал пишется в БД");
    }

    @Test
    @DisplayName("Данные видны второму экземпляру, открытому на той же базе (переживают перезапуск)")
    void dataSurvivesRestart() {
        DataSource dataSource = TestDatabases.h2();
        accessControl(JdbcStorage.create(dataSource)).administration().createAccount("system", "ivanov", Map.of());

        JdbcStorage reopened = JdbcStorage.create(dataSource);

        assertTrue(reopened.accounts().findByLogin("ivanov").isPresent());
    }
}
