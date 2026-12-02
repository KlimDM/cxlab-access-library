package ru.cxlab.access.jdbc;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import javax.sql.DataSource;
import ru.cxlab.access.core.rbac.RoleAssignmentRepository;

final class JdbcRoleAssignmentRepository implements RoleAssignmentRepository {

    private static final String EXISTS = "SELECT role_name FROM cx_role_assignment "
            + "WHERE account_id = ? AND role_name = ?";
    private static final String INSERT = "INSERT INTO cx_role_assignment (account_id, role_name) VALUES (?, ?)";
    private static final String DELETE = "DELETE FROM cx_role_assignment WHERE account_id = ? AND role_name = ?";
    private static final String DELETE_ALL = "DELETE FROM cx_role_assignment WHERE account_id = ?";
    private static final String SELECT_FOR = "SELECT role_name FROM cx_role_assignment WHERE account_id = ?";
    private static final String SELECT_ALL = "SELECT account_id, role_name FROM cx_role_assignment";

    private final Jdbc jdbc;

    JdbcRoleAssignmentRepository(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public void assign(String accountId, String roleName) {
        Objects.requireNonNull(accountId, "accountId");
        Objects.requireNonNull(roleName, "roleName");
        jdbc.transaction(connection -> {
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
        jdbc.update(DELETE, accountId, roleName);
    }

    @Override
    public Set<String> rolesOf(String accountId) {
        Objects.requireNonNull(accountId, "accountId");
        return Set.copyOf(jdbc.query(SELECT_FOR, rs -> rs.getString(1), accountId));
    }

    @Override
    public void revokeAll(String accountId) {
        Objects.requireNonNull(accountId, "accountId");
        jdbc.update(DELETE_ALL, accountId);
    }

    @Override
    public Map<String, Set<String>> findAll() {
        Map<String, Set<String>> result = new HashMap<>();
        jdbc.query(SELECT_ALL,
                rs -> result.computeIfAbsent(rs.getString(1), key -> new HashSet<>()).add(rs.getString(2)));
        return result.entrySet().stream()
                .collect(Collectors.toUnmodifiableMap(Map.Entry::getKey, entry -> Set.copyOf(entry.getValue())));
    }
}
