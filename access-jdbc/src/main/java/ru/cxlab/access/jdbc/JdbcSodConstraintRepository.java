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
import ru.cxlab.access.core.rbac.SodKind;

public final class JdbcSodConstraintRepository implements SodConstraintRepository {

    private static final String DELETE = "DELETE FROM cx_sod_constraint WHERE name = ?";
    private static final String INSERT = "INSERT INTO cx_sod_constraint (name, kind, threshold) VALUES (?, ?, ?)";
    private static final String INSERT_ROLE = "INSERT INTO cx_sod_role (constraint_name, role_name) VALUES (?, ?)";
    private static final String SELECT_ONE = "SELECT name, kind, threshold FROM cx_sod_constraint WHERE name = ?";
    private static final String SELECT_ALL = "SELECT name, kind, threshold FROM cx_sod_constraint ORDER BY name";
    private static final String SELECT_ROLES = "SELECT role_name FROM cx_sod_role WHERE constraint_name = ?";

    private record Row(String name, String kind, int threshold) {
    }

    private final Jdbc jdbc;

    public JdbcSodConstraintRepository(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public void save(SodConstraint constraint) {
        Objects.requireNonNull(constraint, "constraint");
        jdbc.execute(connection -> {
            Jdbc.update(connection, DELETE, constraint.name());
            Jdbc.update(connection, INSERT, constraint.name(), constraint.kind().name(), constraint.threshold());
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
            Optional<Row> row = Jdbc.single(connection, SELECT_ONE, JdbcSodConstraintRepository::row, name);
            return row.isEmpty() ? Optional.empty() : Optional.of(toConstraint(connection, row.get()));
        });
    }

    @Override
    public Collection<SodConstraint> findAll() {
        return jdbc.transaction(connection -> {
            List<SodConstraint> result = new ArrayList<>();
            for (Row row : Jdbc.query(connection, SELECT_ALL, JdbcSodConstraintRepository::row)) {
                result.add(toConstraint(connection, row));
            }
            return List.copyOf(result);
        });
    }

    @Override
    public void delete(String name) {
        Objects.requireNonNull(name, "name");
        jdbc.execute(connection -> Jdbc.update(connection, DELETE, name));
    }

    private static Row row(java.sql.ResultSet rs) throws SQLException {
        return new Row(rs.getString(1), rs.getString(2), rs.getInt(3));
    }

    private static SodConstraint toConstraint(Connection connection, Row row) throws SQLException {
        Set<String> roles = new HashSet<>(Jdbc.query(connection, SELECT_ROLES, rs -> rs.getString(1), row.name()));
        return new SodConstraint(row.name(), SodKind.valueOf(row.kind()), roles, row.threshold());
    }
}
