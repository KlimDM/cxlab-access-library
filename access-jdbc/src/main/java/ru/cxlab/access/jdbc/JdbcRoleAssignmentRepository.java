package ru.cxlab.access.jdbc;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import javax.sql.DataSource;
import ru.cxlab.access.core.rbac.RoleAssignmentRepository;

public final class JdbcRoleAssignmentRepository implements RoleAssignmentRepository {

    private static final String EXISTS = "SELECT role_name FROM cx_role_assignment "
            + "WHERE account_id = ? AND role_name = ?";
    private static final String INSERT = "INSERT INTO cx_role_assignment (account_id, role_name) VALUES (?, ?)";
    private static final String DELETE = "DELETE FROM cx_role_assignment WHERE account_id = ? AND role_name = ?";
    private static final String DELETE_ALL = "DELETE FROM cx_role_assignment WHERE account_id = ?";
    private static final String SELECT_FOR = "SELECT role_name FROM cx_role_assignment WHERE account_id = ?";
    private static final String SELECT_ALL = "SELECT account_id, role_name FROM cx_role_assignment";

    private final Jdbc jdbc;

    public JdbcRoleAssignmentRepository(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public void assign(String accountId, String roleName) {
        Objects.requireNonNull(accountId, "accountId");
        Objects.requireNonNull(roleName, "roleName");
        jdbc.execute(connection -> {
            if (Jdbc.single(connection, EXISTS, rs -> rs.getString(1), accountId, roleName).isEmpty()) {
                Jdbc.update(connection, INSERT, accountId, roleName);
            }
            return null;
        });
    }

    @Override
    public void revoke(String accountId, String roleName) {
        Objects.requireNonNull(accountId, "accountId");
        Objects.requireNonNull(roleName, "roleName");
        jdbc.execute(connection -> Jdbc.update(connection, DELETE, accountId, roleName));
    }

    @Override
    public Set<String> rolesOf(String accountId) {
        Objects.requireNonNull(accountId, "accountId");
        return Set.copyOf(jdbc.transaction(connection ->
                Jdbc.query(connection, SELECT_FOR, rs -> rs.getString(1), accountId)));
    }

    @Override
    public void revokeAll(String accountId) {
        Objects.requireNonNull(accountId, "accountId");
        jdbc.execute(connection -> Jdbc.update(connection, DELETE_ALL, accountId));
    }

    @Override
    public Map<String, Set<String>> findAll() {
        Map<String, Set<String>> result = new HashMap<>();
        jdbc.transaction(connection -> Jdbc.query(connection, SELECT_ALL,
                rs -> result.computeIfAbsent(rs.getString(1), key -> new HashSet<>()).add(rs.getString(2))));
        Map<String, Set<String>> copy = new HashMap<>();
        result.forEach((account, roles) -> copy.put(account, Set.copyOf(roles)));
        return Map.copyOf(copy);
    }
}
