package ru.cxlab.access.core.policy;

import java.util.Objects;
import ru.cxlab.access.core.policy.condition.Condition;
import ru.cxlab.access.core.validation.Validation;

public record AttributeRule(String name, RuleTarget target, Condition condition) {


    public AttributeRule {
        Objects.requireNonNull(name, "name");
        if (!Validation.isName(name)) {
            throw new IllegalArgumentException("invalid rule name");
        }
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(condition, "condition");
    }

    public boolean appliesTo(AccessRequest request) {
        return target.matches(request);
    }

    public boolean isSatisfiedBy(AccessRequest request) {
        return condition.evaluate(request);
    }
}
