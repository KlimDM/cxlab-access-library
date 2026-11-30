package ru.cxlab.access.jdbc;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import javax.sql.DataSource;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.Role;
import ru.cxlab.access.core.rbac.RoleRepository;

public final class JdbcRoleRepository implements RoleRepository {

    private static final String EXISTS = "SELECT name FROM cx_role WHERE name = ?";
    private static final String INSERT = "INSERT INTO cx_role (name) VALUES (?)";
    private static final String DELETE_PERMISSIONS = "DELETE FROM cx_role_permission WHERE role_name = ?";
    private static final String INSERT_PERMISSION = "INSERT INTO cx_role_permission (role_name, resource_type, "
            + "operation) VALUES (?, ?, ?)";
    private static final String DELETE_JUNIORS = "DELETE FROM cx_role_inheritance WHERE senior = ?";
    private static final String INSERT_JUNIOR = "INSERT INTO cx_role_inheritance (senior, junior) VALUES (?, ?)";
    private static final String SELECT_ROLES = "SELECT name FROM cx_role ORDER BY name";
    private static final String SELECT_PERMISSIONS = "SELECT role_name, resource_type, operation "
            + "FROM cx_role_permission";
    private static final String SELECT_INHERITANCE = "SELECT senior, junior FROM cx_role_inheritance";

    private final Jdbc jdbc;

    public JdbcRoleRepository(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public void save(Role role) {
        Objects.requireNonNull(role, "role");
        jdbc.execute(connection -> {
            if (Jdbc.single(connection, EXISTS, rs -> rs.getString(1), role.name()).isEmpty()) {
                Jdbc.update(connection, INSERT, role.name());
            }
            Jdbc.update(connection, DELETE_PERMISSIONS, role.name());
            for (Permission permission : role.permissions()) {
                Jdbc.update(connection, INSERT_PERMISSION, role.name(), permission.resourceType(),
                        permission.operation());
            }
            Jdbc.update(connection, DELETE_JUNIORS, role.name());
            for (Role junior : role.juniors()) {
                Jdbc.update(connection, INSERT_JUNIOR, role.name(), junior.name());
            }
            return null;
        });
    }

    @Override
    public Optional<Role> findByName(String name) {
        Objects.requireNonNull(name, "name");
        return Optional.ofNullable(jdbc.transaction(JdbcRoleRepository::loadAll).get(name));
    }

    @Override
    public Collection<Role> findAll() {
        return List.copyOf(jdbc.transaction(JdbcRoleRepository::loadAll).values());
    }

    private static Map<String, Role> loadAll(Connection connection) throws SQLException {
        Map<String, Role> roles = new LinkedHashMap<>();
        for (String name : Jdbc.query(connection, SELECT_ROLES, rs -> rs.getString(1))) {
            roles.put(name, new Role(name));
        }
        Jdbc.query(connection, SELECT_PERMISSIONS, rs -> {
            Role role = roles.get(rs.getString(1));
            if (role != null) {
                role.grant(new Permission(rs.getString(2), rs.getString(3)));
            }
            return null;
        });
        Jdbc.query(connection, SELECT_INHERITANCE, rs -> {
            Role senior = roles.get(rs.getString(1));
            Role junior = roles.get(rs.getString(2));
            if (senior != null && junior != null) {
                senior.inherit(junior);
            }
            return null;
        });
        return roles;
    }
}
