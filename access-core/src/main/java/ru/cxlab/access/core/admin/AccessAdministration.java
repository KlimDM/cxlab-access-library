package ru.cxlab.access.core.admin;

import java.util.Map;
import java.util.Set;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.rbac.Permission;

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
}
