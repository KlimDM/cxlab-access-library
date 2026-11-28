package ru.cxlab.access.core.rbac;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;
import ru.cxlab.access.core.exception.HierarchyCycleException;
import ru.cxlab.access.core.validation.Validation;

public final class Role {

    private final String name;
    private volatile Set<Permission> permissions = Set.of();
    private volatile Set<Role> juniors = Set.of();

    public Role(String name) {
        Validation.requireNonBlank(name, "name");
        this.name = name;
    }

    public String name() {
        return name;
    }

    public void grant(Permission permission) {
        Objects.requireNonNull(permission, "permission");
        Set<Permission> updated = new LinkedHashSet<>(permissions);
        updated.add(permission);
        permissions = Set.copyOf(updated);
    }

    public void revoke(Permission permission) {
        Objects.requireNonNull(permission, "permission");
        Set<Permission> updated = new LinkedHashSet<>(permissions);
        updated.remove(permission);
        permissions = Set.copyOf(updated);
    }

    public void inherit(Role junior) {
        Objects.requireNonNull(junior, "junior");
        if (junior.juniorsClosure().contains(this)) {
            throw new HierarchyCycleException(name, junior.name);
        }
        Set<Role> updated = new LinkedHashSet<>(juniors);
        updated.add(junior);
        juniors = Set.copyOf(updated);
    }

    public void disinherit(Role junior) {
        Objects.requireNonNull(junior, "junior");
        Set<Role> updated = new LinkedHashSet<>(juniors);
        updated.remove(junior);
        juniors = Set.copyOf(updated);
    }

    public Set<Permission> permissions() {
        return Set.copyOf(permissions);
    }

    public Set<Role> juniors() {
        return Set.copyOf(juniors);
    }

    public Set<Role> juniorsClosure() {
        Set<Role> visited = new HashSet<>();
        Deque<Role> stack = new ArrayDeque<>();
        stack.push(this);
        while (!stack.isEmpty()) {
            Role current = stack.pop();
            if (visited.add(current)) {
                current.juniors.forEach(stack::push);
            }
        }
        return Set.copyOf(visited);
    }

    public Set<Permission> effectivePermissions() {
        Set<Permission> result = new HashSet<>();
        for (Role role : juniorsClosure()) {
            result.addAll(role.permissions);
        }
        return Set.copyOf(result);
    }

    @Override
    public boolean equals(Object other) {
        return this == other || other instanceof Role role && name.equals(role.name);
    }

    @Override
    public int hashCode() {
        return name.hashCode();
    }

    @Override
    public String toString() {
        return "Role[" + name + "]";
    }
}
