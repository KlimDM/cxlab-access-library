package ru.cxlab.access.core.policy.condition;

import java.util.Objects;
import java.util.Set;
import ru.cxlab.access.core.policy.AccessRequest;

public record AttributeIn(AttributeSource source, String name, Set<String> values) implements Condition {

    public AttributeIn {
        Objects.requireNonNull(source, "source");
        AttributeNames.require(name, "name");
        values = Set.copyOf(Objects.requireNonNull(values, "values"));
        if (values.isEmpty()) {
            throw new IllegalArgumentException("values must not be empty");
        }
    }

    @Override
    public Set<String> values() {
        return Set.copyOf(values);
    }

    @Override
    public boolean evaluate(AccessRequest request) {
        String actual = source.valueIn(request, name);
        return actual != null && values.contains(actual);
    }
}
