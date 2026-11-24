package ru.cxlab.access.core.rbac;

import java.util.Collection;
import java.util.Optional;

public interface RoleRepository {

    void save(Role role);

    Optional<Role> findByName(String name);

    Collection<Role> findAll();
}
