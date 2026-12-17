package ru.cxlab.access.jdbc;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import javax.sql.DataSource;
import ru.cxlab.access.core.rbac.SodConstraint;
import ru.cxlab.access.core.rbac.SodConstraintRepository;

final class JdbcSodConstraintRepository implements SodConstraintRepository {

    private static final String DELETE = "DELETE FROM cx_sod_constraint WHERE name = ?";
    private static final String INSERT = "INSERT INTO cx_sod_constraint (name) VALUES (?)";
    private static final String INSERT_ROLE = "INSERT INTO cx_sod_role (constraint_name, role_name) VALUES (?, ?)";
    private static final String SELECT_ONE = "SELECT name FROM cx_sod_constraint WHERE name = ?";
    private static final String SELECT_ALL = "SELECT name FROM cx_sod_constraint ORDER BY name";
    private static final String SELECT_ROLES = "SELECT role_name FROM cx_sod_role WHERE constraint_name = ?";

    private final Jdbc jdbc;

    JdbcSodConstraintRepository(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public void save(SodConstraint constraint) {
        Objects.requireNonNull(constraint, "constraint");
        jdbc.transaction(connection -> {
            Jdbc.update(connection, DELETE, constraint.name());
            Jdbc.update(connection, INSERT, constraint.name());
            for (String role : constraint.roles()) {
                Jdbc.update(connection, INSERT_ROLE, constraint.name(), role);
            }
            return null;
        });
    }

    @Override
    public Optional<SodConstraint> findByName(String name) {
        Objects.requireNonNull(name, "name");
        return jdbc.transaction(connection -> {
            Optional<String> found = Jdbc.single(connection, SELECT_ONE, rs -> rs.getString(1), name);
            return found.isEmpty() ? Optional.empty() : Optional.of(toConstraint(connection, found.get()));
        });
    }

    @Override
    public Collection<SodConstraint> findAll() {
        return jdbc.transaction(connection -> {
            List<SodConstraint> result = new ArrayList<>();
            for (String name : Jdbc.query(connection, SELECT_ALL, rs -> rs.getString(1))) {
                result.add(toConstraint(connection, name));
            }
            return List.copyOf(result);
        });
    }

    @Override
    public void delete(String name) {
        Objects.requireNonNull(name, "name");
        jdbc.update(DELETE, name);
    }

    private static SodConstraint toConstraint(Connection connection, String name) throws SQLException {
        Set<String> roles = new HashSet<>(Jdbc.query(connection, SELECT_ROLES, rs -> rs.getString(1), name));
        return new SodConstraint(name, roles);
    }
}
