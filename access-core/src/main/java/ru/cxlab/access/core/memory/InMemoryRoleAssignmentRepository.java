package ru.cxlab.access.core.memory;

import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import ru.cxlab.access.core.rbac.RoleAssignmentRepository;

public final class InMemoryRoleAssignmentRepository implements RoleAssignmentRepository {

    private final Map<String, Set<String>> assignments = new ConcurrentHashMap<>();

    @Override
    public void assign(String accountId, String roleName) {
        Objects.requireNonNull(accountId, "accountId");
        Objects.requireNonNull(roleName, "roleName");
        assignments.compute(accountId, (id, current) -> {
            Set<String> updated = current == null ? new HashSet<>() : new HashSet<>(current);
            updated.add(roleName);
            return Set.copyOf(updated);
        });
    }

    @Override
    public void revoke(String accountId, String roleName) {
        Objects.requireNonNull(accountId, "accountId");
        Objects.requireNonNull(roleName, "roleName");
        assignments.computeIfPresent(accountId, (id, current) -> {
            Set<String> updated = new HashSet<>(current);
            updated.remove(roleName);
            return updated.isEmpty() ? null : Set.copyOf(updated);
        });
    }

    @Override
    public Set<String> rolesOf(String accountId) {
        Objects.requireNonNull(accountId, "accountId");
        return assignments.getOrDefault(accountId, Set.of());
    }

    @Override
    public void revokeAll(String accountId) {
        Objects.requireNonNull(accountId, "accountId");
        assignments.remove(accountId);
    }

    @Override
    public Map<String, Set<String>> findAll() {
        return Map.copyOf(assignments);
    }
}
