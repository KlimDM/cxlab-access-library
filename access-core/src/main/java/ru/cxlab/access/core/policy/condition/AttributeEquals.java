package ru.cxlab.access.core.policy.condition;

import java.util.Objects;
import ru.cxlab.access.core.policy.AccessRequest;

public record AttributeEquals(AttributeSource source, String name, String value) implements Condition {

    public AttributeEquals {
        Objects.requireNonNull(source, "source");
        AttributeNames.require(name, "name");
        Objects.requireNonNull(value, "value");
    }

    @Override
    public boolean evaluate(AccessRequest request) {
        return value.equals(source.valueIn(request, name));
    }
}
