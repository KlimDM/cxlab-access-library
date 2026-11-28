package ru.cxlab.access.core.rbac;

import java.util.Collection;
import java.util.Optional;

public interface SodConstraintRepository {

    void save(SodConstraint constraint);

    Optional<SodConstraint> findByName(String name);

    Collection<SodConstraint> findAll();

    void delete(String name);
}
