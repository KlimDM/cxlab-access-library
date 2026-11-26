package ru.cxlab.access.core.memory;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import ru.cxlab.access.core.rbac.SodConstraint;
import ru.cxlab.access.core.rbac.SodConstraintRepository;

public final class InMemorySodConstraintRepository implements SodConstraintRepository {

    private final Map<String, SodConstraint> constraints = new ConcurrentHashMap<>();

    @Override
    public void save(SodConstraint constraint) {
        Objects.requireNonNull(constraint, "constraint");
        constraints.put(constraint.name(), constraint);
    }

    @Override
    public Optional<SodConstraint> findByName(String name) {
        Objects.requireNonNull(name, "name");
        return Optional.ofNullable(constraints.get(name));
    }

    @Override
    public Collection<SodConstraint> findAll() {
        return List.copyOf(constraints.values());
    }

    @Override
    public void delete(String name) {
        Objects.requireNonNull(name, "name");
        constraints.remove(name);
    }
}
