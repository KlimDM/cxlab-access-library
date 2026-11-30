package ru.cxlab.access.jdbc;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import javax.sql.DataSource;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.account.AccountState;
import ru.cxlab.access.core.account.LoginFormat;

public final class JdbcAccountRepository implements AccountRepository {

    private static final String UPDATE = "UPDATE cx_account SET login = ?, login_key = ?, state = ?, password_hash = ? "
            + "WHERE id = ?";
    private static final String INSERT = "INSERT INTO cx_account (id, login, login_key, state, password_hash) "
            + "VALUES (?, ?, ?, ?, ?)";
    private static final String DELETE_ATTRIBUTES = "DELETE FROM cx_account_attribute WHERE account_id = ?";
    private static final String INSERT_ATTRIBUTE = "INSERT INTO cx_account_attribute (account_id, attr_name, "
            + "attr_value) VALUES (?, ?, ?)";
    private static final String SELECT_BY_ID = "SELECT id, login, state, password_hash FROM cx_account WHERE id = ?";
    private static final String SELECT_BY_LOGIN = "SELECT id, login, state, password_hash FROM cx_account "
            + "WHERE login_key = ?";
    private static final String SELECT_ATTRIBUTES = "SELECT attr_name, attr_value FROM cx_account_attribute "
            + "WHERE account_id = ?";
    private static final String DELETE = "DELETE FROM cx_account WHERE id = ?";

    private record Row(String id, String login, String state, String passwordHash) {
    }

    private final Jdbc jdbc;

    public JdbcAccountRepository(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public void save(Account account) {
        Objects.requireNonNull(account, "account");
        String hash = account.passwordHash().orElse(null);
        String key = LoginFormat.normalize(account.login());
        jdbc.execute(connection -> {
            int updated = Jdbc.update(connection, UPDATE, account.login(), key, account.state().name(), hash,
                    account.id());
            if (updated == 0) {
                Jdbc.update(connection, INSERT, account.id(), account.login(), key, account.state().name(), hash);
            }
            Jdbc.update(connection, DELETE_ATTRIBUTES, account.id());
            for (Map.Entry<String, String> attribute : account.attributes().entrySet()) {
                Jdbc.update(connection, INSERT_ATTRIBUTE, account.id(), attribute.getKey(), attribute.getValue());
            }
            return null;
        });
    }

    @Override
    public Optional<Account> findById(String id) {
        Objects.requireNonNull(id, "id");
        return jdbc.transaction(connection -> load(connection, SELECT_BY_ID, id));
    }

    @Override
    public Optional<Account> findByLogin(String login) {
        Objects.requireNonNull(login, "login");
        return jdbc.transaction(connection -> load(connection, SELECT_BY_LOGIN, LoginFormat.normalize(login)));
    }

    @Override
    public void delete(String id) {
        Objects.requireNonNull(id, "id");
        jdbc.execute(connection -> Jdbc.update(connection, DELETE, id));
    }

    private static Optional<Account> load(Connection connection, String sql, String key) throws SQLException {
        Optional<Row> row = Jdbc.single(connection, sql,
                rs -> new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4)), key);
        if (row.isEmpty()) {
            return Optional.empty();
        }
        Map<String, String> attributes = new HashMap<>();
        Jdbc.query(connection, SELECT_ATTRIBUTES, rs -> attributes.put(rs.getString(1), rs.getString(2)),
                row.get().id());
        Account account = new Account(row.get().id(), row.get().login(), attributes);
        if (row.get().passwordHash() != null) {
            account.changePasswordHash(row.get().passwordHash());
        }
        if (!AccountState.ACTIVE.name().equals(row.get().state())) {
            account.block();
        }
        return Optional.of(account);
    }
}
