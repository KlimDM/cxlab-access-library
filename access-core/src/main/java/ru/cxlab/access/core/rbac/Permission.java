package ru.cxlab.access.core.rbac;

import ru.cxlab.access.core.validation.Validation;

public record Permission(String resourceType, String operation) {

    public Permission {
        Validation.requireNonBlank(resourceType, "resourceType");
        Validation.requireNonBlank(operation, "operation");
    }

    public boolean covers(String type, String requestedOperation) {
        return resourceType.equals(type) && operation.equals(requestedOperation);
    }
}
