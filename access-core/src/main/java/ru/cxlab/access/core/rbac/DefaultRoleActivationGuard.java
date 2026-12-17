package ru.cxlab.access.core.rbac;

import java.time.Clock;
import java.util.Objects;
import java.util.Set;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.token.exception.RoleActivationDeniedException;
import ru.cxlab.access.token.session.RoleActivationGuard;

public final class DefaultRoleActivationGuard implements RoleActivationGuard {

    private final AccountRepository accounts;
    private final RoleRepository roles;
    private final RoleAssignmentRepository assignments;
    private final AuditLog auditLog;
    private final Clock clock;

    public DefaultRoleActivationGuard(AccountRepository accounts, RoleRepository roles,
            RoleAssignmentRepository assignments, AuditLog auditLog, Clock clock) {
        this.accounts = Objects.requireNonNull(accounts, "accounts");
        this.roles = Objects.requireNonNull(roles, "roles");
        this.assignments = Objects.requireNonNull(assignments, "assignments");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void check(String accountId, Set<String> activeRoles, String candidateRole) {
        Objects.requireNonNull(accountId, "accountId");
        Objects.requireNonNull(activeRoles, "activeRoles");
        Objects.requireNonNull(candidateRole, "candidateRole");

        boolean active = accounts.findById(accountId).map(Account::isActive).orElse(false);
        if (!active) {
            deny(accountId, candidateRole, "ACCOUNT_INACTIVE");
        }
        if (!assignments.rolesOf(accountId).contains(candidateRole)) {
            deny(accountId, candidateRole, "NOT_ASSIGNED");
        }
        if (roles.findByName(candidateRole).isEmpty()) {
            deny(accountId, candidateRole, "UNKNOWN_ROLE");
        }
    }

    private void deny(String accountId, String candidateRole, String reasonCode) {
        auditLog.append(new AuditRecord(clock.instant(), AuditEventType.ROLE_ACTIVATION_DENIED,
                "account:" + accountId, "role:" + candidateRole, "activate", "DENIED:" + reasonCode));
        throw new RoleActivationDeniedException(reasonCode, "Role activation denied: " + reasonCode);
    }
}
