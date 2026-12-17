package ru.cxlab.access.core.rbac;

import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import ru.cxlab.access.core.validation.Validation;

public record SodConstraint(String name, Set<String> roles) {

    public SodConstraint {
        Validation.requireNonBlank(name, "name");
        roles = Set.copyOf(Objects.requireNonNull(roles, "roles"));
        if (roles.size() < 2) {
            throw new IllegalArgumentException("constraint must contain at least 2 roles");
        }
        if (roles.stream().anyMatch(String::isBlank)) {
            throw new IllegalArgumentException("role name must not be blank");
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
        return roles.stream().filter(held::contains).count() >= 2;
    }
}
