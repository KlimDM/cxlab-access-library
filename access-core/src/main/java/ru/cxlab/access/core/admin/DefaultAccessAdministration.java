package ru.cxlab.access.core.admin;

import java.time.Clock;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.account.LoginFormat;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.rbac.HierarchyCycleException;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.Role;
import ru.cxlab.access.core.rbac.RoleAssignmentRepository;
import ru.cxlab.access.core.rbac.RoleRepository;

public final class DefaultAccessAdministration implements AccessAdministration {

    private static final String SUCCESS = "SUCCESS";
    private static final String DENIED = "DENIED:";

    private final AccountRepository accounts;
    private final RoleRepository roles;
    private final RoleAssignmentRepository assignments;
    private final AuditLog auditLog;
    private final Clock clock;

    public DefaultAccessAdministration(AccountRepository accounts, RoleRepository roles,
            RoleAssignmentRepository assignments, AuditLog auditLog, Clock clock) {
        this.accounts = Objects.requireNonNull(accounts, "accounts");
        this.roles = Objects.requireNonNull(roles, "roles");
        this.assignments = Objects.requireNonNull(assignments, "assignments");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public synchronized Account createAccount(String actor, String login, Map<String, String> attributes) {
        requireActor(actor);
        Objects.requireNonNull(login, "login");
        Objects.requireNonNull(attributes, "attributes");
        if (!LoginFormat.isAllowed(login)) {
            InvalidLoginException error = new InvalidLoginException();
            log(actor, AuditEventType.ACCOUNT_CREATED, "login:<invalid>", "create", DENIED + error.reasonCode());
            throw error;
        }
        if (accounts.findByLogin(login).isPresent()) {
            DuplicateLoginException error = new DuplicateLoginException(login);
            log(actor, AuditEventType.ACCOUNT_CREATED, "login:" + login, "create", DENIED + error.reasonCode());
            throw error;
        }
        Account account = new Account(UUID.randomUUID().toString(), login, attributes);
        accounts.save(account);
        log(actor, AuditEventType.ACCOUNT_CREATED, account(account.id()), "create", SUCCESS);
        return account;
    }

    @Override
    public synchronized void updateAccountAttributes(String actor, String accountId, Map<String, String> attributes) {
        Objects.requireNonNull(attributes, "attributes");
        Account existing = accounts.findById(Objects.requireNonNull(accountId, "accountId")).orElse(null);
        String changed = existing == null ? "" : changedAttributeNames(existing.attributes(), attributes);
        audited(actor, AuditEventType.ACCOUNT_CHANGED, account(accountId), "attributes(" + changed + ")", () -> {
            Account account = requireAccount(accountId);
            account.changeAttributes(attributes);
            accounts.save(account);
        });
    }

    @Override
    public synchronized void blockAccount(String actor, String accountId) {
        audited(actor, AuditEventType.ACCOUNT_BLOCKED, account(accountId), "block", () -> {
            Account account = requireAccount(accountId);
            account.block();
            accounts.save(account);
        });
    }

    @Override
    public synchronized void deleteAccount(String actor, String accountId) {
        audited(actor, AuditEventType.ACCOUNT_DELETED, account(accountId), "delete", () -> {
            requireAccount(accountId);
            assignments.revokeAll(accountId);
            accounts.delete(accountId);
        });
    }

    @Override
    public synchronized void createRole(String actor, String roleName) {
        audited(actor, AuditEventType.ROLE_CHANGED, role(roleName), "create", () -> {
            if (roles.findByName(roleName).isPresent()) {
                throw new DuplicateRoleException(roleName);
            }
            roles.save(new Role(roleName));
        });
    }

    @Override
    public synchronized void grantPermission(String actor, String roleName, Permission permission) {
        Objects.requireNonNull(permission, "permission");
        audited(actor, AuditEventType.ROLE_CHANGED, role(roleName), "grant(" + format(permission) + ")", () -> {
            Role role = requireRole(roleName);
            role.grant(permission);
            roles.save(role);
        });
    }

    @Override
    public synchronized void revokePermission(String actor, String roleName, Permission permission) {
        Objects.requireNonNull(permission, "permission");
        audited(actor, AuditEventType.ROLE_CHANGED, role(roleName), "revoke(" + format(permission) + ")", () -> {
            Role role = requireRole(roleName);
            role.revoke(permission);
            roles.save(role);
        });
    }

    @Override
    public synchronized void addInheritance(String actor, String seniorRole, String juniorRole) {
        audited(actor, AuditEventType.ROLE_CHANGED, role(seniorRole), "inherit(" + juniorRole + ")", () -> {
            Role senior = requireRole(seniorRole);
            Role junior = requireRole(juniorRole);
            senior.inherit(junior);
            roles.save(senior);
        });
    }

    @Override
    public synchronized void removeInheritance(String actor, String seniorRole, String juniorRole) {
        audited(actor, AuditEventType.ROLE_CHANGED, role(seniorRole), "disinherit(" + juniorRole + ")", () -> {
            Role senior = requireRole(seniorRole);
            Role junior = requireRole(juniorRole);
            senior.disinherit(junior);
            roles.save(senior);
        });
    }

    @Override
    public synchronized void assignRole(String actor, String accountId, String roleName) {
        audited(actor, AuditEventType.ROLE_ASSIGNED, account(accountId), "assign(" + roleName + ")", () -> {
            requireAccount(accountId);
            requireRole(roleName);
            assignments.assign(accountId, roleName);
        });
    }

    @Override
    public synchronized void revokeRole(String actor, String accountId, String roleName) {
        audited(actor, AuditEventType.ROLE_REVOKED, account(accountId), "revoke(" + roleName + ")", () -> {
            requireAccount(accountId);
            assignments.revoke(accountId, roleName);
        });
    }

    @Override
    public Set<String> assignedRoles(String accountId) {
        requireAccount(accountId);
        return assignments.rolesOf(accountId);
    }

    private void audited(String actor, AuditEventType type, String object, String operation, Runnable action) {
        requireActor(actor);
        try {
            action.run();
        } catch (AccessAdministrationException e) {
            log(actor, type, object, operation, DENIED + e.reasonCode());
            throw e;
        } catch (HierarchyCycleException e) {
            log(actor, type, object, operation, DENIED + "HIERARCHY_CYCLE");
            throw e;
        }
        log(actor, type, object, operation, SUCCESS);
    }

    private void log(String actor, AuditEventType type, String object, String operation, String result) {
        auditLog.append(new AuditRecord(clock.instant(), type, actor, object, operation, result));
    }

    private Account requireAccount(String accountId) {
        Objects.requireNonNull(accountId, "accountId");
        return accounts.findById(accountId).orElseThrow(() -> new UnknownAccountException(accountId));
    }

    private Role requireRole(String roleName) {
        Objects.requireNonNull(roleName, "roleName");
        return roles.findByName(roleName).orElseThrow(() -> new UnknownRoleException(roleName));
    }

    private static void requireActor(String actor) {
        Objects.requireNonNull(actor, "actor");
        if (actor.isBlank()) {
            throw new IllegalArgumentException("actor must not be blank");
        }
    }

    private static String account(String accountId) {
        return "account:" + accountId;
    }

    private static String role(String roleName) {
        return "role:" + roleName;
    }

    private static String changedAttributeNames(Map<String, String> before, Map<String, String> after) {
        Set<String> names = new TreeSet<>(before.keySet());
        names.addAll(after.keySet());
        names.removeIf(name -> Objects.equals(before.get(name), after.get(name)));
        return String.join(",", names);
    }

    private static String format(Permission permission) {
        return permission.resourceType() + ":" + permission.operation();
    }
}
