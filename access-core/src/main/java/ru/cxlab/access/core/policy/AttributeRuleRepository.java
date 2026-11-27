package ru.cxlab.access.core.policy;

import java.util.Collection;
import java.util.Optional;

public interface AttributeRuleRepository {

    void save(AttributeRule rule);

    Optional<AttributeRule> findByName(String name);

    Collection<AttributeRule> findAll();

    void delete(String name);
}
