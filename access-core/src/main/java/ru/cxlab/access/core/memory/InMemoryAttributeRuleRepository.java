package ru.cxlab.access.core.memory;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import ru.cxlab.access.core.policy.AttributeRule;
import ru.cxlab.access.core.policy.AttributeRuleRepository;

public final class InMemoryAttributeRuleRepository implements AttributeRuleRepository {

    private final Map<String, AttributeRule> rules = new ConcurrentHashMap<>();

    @Override
    public void save(AttributeRule rule) {
        Objects.requireNonNull(rule, "rule");
        rules.put(rule.name(), rule);
    }

    @Override
    public Optional<AttributeRule> findByName(String name) {
        Objects.requireNonNull(name, "name");
        return Optional.ofNullable(rules.get(name));
    }

    @Override
    public Collection<AttributeRule> findAll() {
        return List.copyOf(rules.values());
    }

    @Override
    public void delete(String name) {
        Objects.requireNonNull(name, "name");
        rules.remove(name);
    }
}
