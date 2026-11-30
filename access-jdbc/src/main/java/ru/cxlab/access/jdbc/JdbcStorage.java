package ru.cxlab.access.jdbc;

import java.time.Clock;
import java.util.Objects;
import javax.sql.DataSource;
import ru.cxlab.access.core.AccessControl;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.audit.AuditTrailStore;
import ru.cxlab.access.core.rbac.RoleAssignmentRepository;
import ru.cxlab.access.core.rbac.RoleRepository;
import ru.cxlab.access.core.rbac.SodConstraintRepository;
import ru.cxlab.access.token.TokenStore;

public final class JdbcStorage {

    private final AccountRepository accounts;
    private final RoleRepository roles;
    private final RoleAssignmentRepository assignments;
    private final SodConstraintRepository sodConstraints;
    private final TokenStore tokens;
    private final AuditTrailStore auditTrail;

    private JdbcStorage(DataSource dataSource, Clock clock) {
        this.accounts = new JdbcAccountRepository(dataSource);
        this.roles = new JdbcRoleRepository(dataSource);
        this.assignments = new JdbcRoleAssignmentRepository(dataSource);
        this.sodConstraints = new JdbcSodConstraintRepository(dataSource);
        this.tokens = new JdbcTokenStore(dataSource, clock);
        this.auditTrail = new JdbcAuditTrailStore(dataSource);
    }

    public static JdbcStorage create(DataSource dataSource) {
        return create(dataSource, Clock.systemUTC());
    }

    public static JdbcStorage create(DataSource dataSource, Clock clock) {
        Objects.requireNonNull(dataSource, "dataSource");
        Objects.requireNonNull(clock, "clock");
        JdbcSchema.create(dataSource);
        return new JdbcStorage(dataSource, clock);
    }

    public AccessControl.Builder applyTo(AccessControl.Builder builder) {
        return Objects.requireNonNull(builder, "builder")
                .accounts(accounts)
                .roles(roles)
                .assignments(assignments)
                .sodConstraints(sodConstraints)
                .tokenStore(tokens)
                .auditTrail(auditTrail);
    }

    public AccountRepository accounts() {
        return accounts;
    }

    public RoleRepository roles() {
        return roles;
    }
}
