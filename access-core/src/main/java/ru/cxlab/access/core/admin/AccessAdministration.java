package ru.cxlab.access.core.admin;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.policy.AttributeRule;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.Role;
import ru.cxlab.access.core.rbac.SodConstraint;

public interface AccessAdministration {

    Account createAccount(String actor, String login, Map<String, String> attributes);

    void updateAccountAttributes(String actor, String accountId, Map<String, String> attributes);

    void blockAccount(String actor, String accountId);

    void deleteAccount(String actor, String accountId);

    void createRole(String actor, String roleName);

    void grantPermission(String actor, String roleName, Permission permission);

    void revokePermission(String actor, String roleName, Permission permission);

    void addInheritance(String actor, String seniorRole, String juniorRole);

    void removeInheritance(String actor, String seniorRole, String juniorRole);

    void assignRole(String actor, String accountId, String roleName);

    void revokeRole(String actor, String accountId, String roleName);

    Set<String> assignedRoles(String accountId);

    List<Account> accounts();

    Collection<Role> roles();

    Collection<SodConstraint> sodConstraints();

    void addSodConstraint(String actor, SodConstraint constraint);

    void removeSodConstraint(String actor, String constraintName);

    void addAttributeRule(String actor, AttributeRule rule);

    void removeAttributeRule(String actor, String ruleName);
}
