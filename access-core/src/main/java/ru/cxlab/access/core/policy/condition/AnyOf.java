package ru.cxlab.access.core.policy.condition;

import java.util.List;
import java.util.Objects;
import ru.cxlab.access.core.policy.AccessRequest;

public record AnyOf(List<Condition> conditions) implements Condition {

    public AnyOf {
        conditions = List.copyOf(Objects.requireNonNull(conditions, "conditions"));
        if (conditions.isEmpty()) {
            throw new IllegalArgumentException("conditions must not be empty");
        }
    }

    public static AnyOf of(Condition... conditions) {
        return new AnyOf(List.of(conditions));
    }

    @Override
    public List<Condition> conditions() {
        return List.copyOf(conditions);
    }

    @Override
    public boolean evaluate(AccessRequest request) {
        return conditions.stream().anyMatch(condition -> condition.evaluate(request));
    }
}
