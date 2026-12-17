package ru.cxlab.access.core;

import java.time.Clock;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.admin.AccessAdministration;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.policy.AttributeRule;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.Role;
import ru.cxlab.access.core.rbac.SodConstraint;
import ru.cxlab.access.token.TokenService;
import ru.cxlab.access.token.session.SessionManager;

final class TokenAwareAdministration implements AccessAdministration {

    private final AccessAdministration delegate;
    private final TokenService tokens;
    private final SessionManager sessions;
    private final AuditLog auditLog;
    private final Clock clock;

    TokenAwareAdministration(AccessAdministration delegate, TokenService tokens, SessionManager sessions,
            AuditLog auditLog, Clock clock) {
        this.delegate = Objects.requireNonNull(delegate, "delegate");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        this.sessions = Objects.requireNonNull(sessions, "sessions");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public Account createAccount(String actor, String login, Map<String, String> attributes) {
        return delegate.createAccount(actor, login, attributes);
    }

    @Override
    public void updateAccountAttributes(String actor, String accountId, Map<String, String> attributes) {
        delegate.updateAccountAttributes(actor, accountId, attributes);
    }

    @Override
    public void blockAccount(String actor, String accountId) {
        delegate.blockAccount(actor, accountId);
        revokeAll(actor, accountId, "block");
    }

    @Override
    public void deleteAccount(String actor, String accountId) {
        delegate.deleteAccount(actor, accountId);
        revokeAll(actor, accountId, "delete");
    }

    @Override
    public void createRole(String actor, String roleName) {
        delegate.createRole(actor, roleName);
    }

    @Override
    public void grantPermission(String actor, String roleName, Permission permission) {
        delegate.grantPermission(actor, roleName, permission);
    }

    @Override
    public void revokePermission(String actor, String roleName, Permission permission) {
        delegate.revokePermission(actor, roleName, permission);
    }

    @Override
    public void addInheritance(String actor, String seniorRole, String juniorRole) {
        delegate.addInheritance(actor, seniorRole, juniorRole);
    }

    @Override
    public void removeInheritance(String actor, String seniorRole, String juniorRole) {
        delegate.removeInheritance(actor, seniorRole, juniorRole);
    }

    @Override
    public void assignRole(String actor, String accountId, String roleName) {
        delegate.assignRole(actor, accountId, roleName);
        revokeAll(actor, accountId, "role-assigned");
    }

    @Override
    public void revokeRole(String actor, String accountId, String roleName) {
        delegate.revokeRole(actor, accountId, roleName);
        revokeAll(actor, accountId, "role-revoked");
    }

    @Override
    public Set<String> assignedRoles(String accountId) {
        return delegate.assignedRoles(accountId);
    }

    @Override
    public List<Account> accounts() {
        return delegate.accounts();
    }

    @Override
    public Collection<Role> roles() {
        return delegate.roles();
    }

    @Override
    public Collection<SodConstraint> sodConstraints() {
        return delegate.sodConstraints();
    }

    @Override
    public void addSodConstraint(String actor, SodConstraint constraint) {
        delegate.addSodConstraint(actor, constraint);
    }

    @Override
    public void removeSodConstraint(String actor, String constraintName) {
        delegate.removeSodConstraint(actor, constraintName);
    }

    @Override
    public void addAttributeRule(String actor, AttributeRule rule) {
        delegate.addAttributeRule(actor, rule);
    }

    @Override
    public void removeAttributeRule(String actor, String ruleName) {
        delegate.removeAttributeRule(actor, ruleName);
    }

    private void revokeAll(String actor, String accountId, String reason) {
        int closedSessions = sessions.closeAllForAccount(accountId).size();
        int revokedTokens = tokens.revokeAllForAccount(accountId);
        if (closedSessions > 0 || revokedTokens > 0) {
            auditLog.append(new AuditRecord(clock.instant(), AuditEventType.TOKEN_REVOKED, actor,
                    "account:" + accountId, "revoke-all(" + reason + ")",
                    "SUCCESS:tokens=" + revokedTokens + ",sessions=" + closedSessions));
        }
    }
}
