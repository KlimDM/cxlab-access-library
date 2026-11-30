package ru.cxlab.access.core.policy.condition;

import java.util.Objects;
import ru.cxlab.access.core.policy.AccessRequest;

public record Not(Condition condition) implements Condition {

    public Not {
        Objects.requireNonNull(condition, "condition");
    }

    @Override
    public boolean evaluate(AccessRequest request) {
        return !condition.evaluate(request);
    }
}
