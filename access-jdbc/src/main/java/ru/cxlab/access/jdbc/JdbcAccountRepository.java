package ru.cxlab.access.jdbc;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import javax.sql.DataSource;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.account.AccountState;
import ru.cxlab.access.core.account.LoginFormat;

final class JdbcAccountRepository implements AccountRepository {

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
    private static final String SELECT_ALL = "SELECT id, login, state, password_hash FROM cx_account "
            + "ORDER BY login_key";
    private static final String SELECT_ATTRIBUTES = "SELECT attr_name, attr_value FROM cx_account_attribute "
            + "WHERE account_id = ?";
    private static final String DELETE = "DELETE FROM cx_account WHERE id = ?";

    private record Row(String id, String login, String state, String passwordHash) {

        static Row of(ResultSet rs) throws SQLException {
            return new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4));
        }
    }

    private final Jdbc jdbc;

    JdbcAccountRepository(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public void save(Account account) {
        Objects.requireNonNull(account, "account");
        String hash = account.passwordHash().orElse(null);
        String key = LoginFormat.normalize(account.login());
        jdbc.transaction(connection -> {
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
        return jdbc.transaction(connection -> load(connection, Jdbc.single(connection, SELECT_BY_ID, Row::of, id)));
    }

    @Override
    public Optional<Account> findByLogin(String login) {
        Objects.requireNonNull(login, "login");
        String key = LoginFormat.normalize(login);
        return jdbc.transaction(connection -> load(connection, Jdbc.single(connection, SELECT_BY_LOGIN, Row::of, key)));
    }

    @Override
    public List<Account> findAll() {
        return jdbc.transaction(connection -> {
            List<Account> result = new ArrayList<>();
            for (Row row : Jdbc.query(connection, SELECT_ALL, Row::of)) {
                load(connection, Optional.of(row)).ifPresent(result::add);
            }
            return List.copyOf(result);
        });
    }

    @Override
    public void delete(String id) {
        Objects.requireNonNull(id, "id");
        jdbc.update(DELETE, id);
    }

    private static Optional<Account> load(Connection connection, Optional<Row> found) throws SQLException {
        if (found.isEmpty()) {
            return Optional.empty();
        }
        Row row = found.get();
        Map<String, String> attributes = new HashMap<>();
        Jdbc.query(connection, SELECT_ATTRIBUTES, rs -> attributes.put(rs.getString(1), rs.getString(2)), row.id());
        Account account = new Account(row.id(), row.login(), attributes);
        if (row.passwordHash() != null) {
            account.changePasswordHash(row.passwordHash());
        }
        if (!AccountState.ACTIVE.name().equals(row.state())) {
            account.block();
        }
        return Optional.of(account);
    }
}
