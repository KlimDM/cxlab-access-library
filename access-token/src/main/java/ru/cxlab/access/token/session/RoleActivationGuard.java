package ru.cxlab.access.token.session;

import java.util.Set;

public interface RoleActivationGuard {

    void check(String accountId, Set<String> activeRoles, String candidateRole);
}
