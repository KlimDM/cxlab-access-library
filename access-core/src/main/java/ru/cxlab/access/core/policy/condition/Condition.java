package ru.cxlab.access.core.policy.condition;

import ru.cxlab.access.core.policy.AccessRequest;

public interface Condition {

    boolean evaluate(AccessRequest request);
}
