package ru.cxlab.access.core.policy;

import java.util.Objects;

public record RuleTarget(String resourceType, String operation) {

    public RuleTarget {
        Objects.requireNonNull(resourceType, "resourceType");
        Objects.requireNonNull(operation, "operation");
        if (resourceType.isBlank() || operation.isBlank()) {
            throw new IllegalArgumentException("resourceType and operation must not be blank");
        }
    }

    public boolean matches(AccessRequest request) {
        return resourceType.equals(request.resource().type()) && operation.equals(request.operation());
    }
}
