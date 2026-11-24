package ru.cxlab.access.core.memory;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import ru.cxlab.access.core.rbac.Role;
import ru.cxlab.access.core.rbac.RoleRepository;

public final class InMemoryRoleRepository implements RoleRepository {

    private final Map<String, Role> roles = new ConcurrentHashMap<>();

    @Override
    public void save(Role role) {
        Objects.requireNonNull(role, "role");
        roles.put(role.name(), role);
    }

    @Override
    public Optional<Role> findByName(String name) {
        Objects.requireNonNull(name, "name");
        return Optional.ofNullable(roles.get(name));
    }

    @Override
    public Collection<Role> findAll() {
        return List.copyOf(roles.values());
    }
}
