package ru.cxlab.access.core.rbac;

import java.util.Map;
import java.util.Set;

public interface RoleAssignmentRepository {

    void assign(String accountId, String roleName);

    void revoke(String accountId, String roleName);

    Set<String> rolesOf(String accountId);

    void revokeAll(String accountId);

    Map<String, Set<String>> findAll();
}
