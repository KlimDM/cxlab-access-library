package ru.cxlab.access.core.rbac;

import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import ru.cxlab.access.core.validation.Validation;

public record SodConstraint(String name, SodKind kind, Set<String> roles, int threshold) {

    public SodConstraint {
        Validation.requireNonBlank(name, "name");
        Objects.requireNonNull(kind, "kind");
        roles = Set.copyOf(Objects.requireNonNull(roles, "roles"));
        if (roles.size() < 2) {
            throw new IllegalArgumentException("constraint must contain at least 2 roles");
        }
        if (roles.stream().anyMatch(String::isBlank)) {
            throw new IllegalArgumentException("role name must not be blank");
        }
        if (threshold < 2 || threshold > roles.size()) {
            throw new IllegalArgumentException("threshold must be between 2 and the number of roles");
        }
    }

    @Override
    public Set<String> roles() {
        return Set.copyOf(roles);
    }

    public boolean isViolatedBy(Set<Role> userRoles) {
        Objects.requireNonNull(userRoles, "userRoles");
        Set<String> held = userRoles.stream()
                .flatMap(role -> role.juniorsClosure().stream())
                .map(Role::name)
                .collect(Collectors.toSet());
        long matched = roles.stream().filter(held::contains).count();
        return matched >= threshold;
    }
}
