package ru.cxlab.access.core.policy;

import java.util.Map;
import java.util.Objects;
import ru.cxlab.access.token.session.Session;
import ru.cxlab.access.core.validation.Validation;

public record AccessRequest(
        Session session,
        Map<String, String> subjectAttributes,
        Resource resource,
        String operation,
        Map<String, String> environment,
        boolean attributeSourceFailed) {


    public AccessRequest {
        Objects.requireNonNull(session, "session");
        subjectAttributes = Map.copyOf(Objects.requireNonNull(subjectAttributes, "subjectAttributes"));
        Objects.requireNonNull(resource, "resource");
        Objects.requireNonNull(operation, "operation");
        if (!Validation.isName(operation)) {
            throw new IllegalArgumentException("invalid operation");
        }
        environment = Map.copyOf(Objects.requireNonNull(environment, "environment"));
    }

    public static AccessRequest of(Session session, Resource resource, String operation) {
        return new AccessRequest(session, Map.of(), resource, operation, Map.of(), false);
    }

    @Override
    public Map<String, String> subjectAttributes() {
        return Map.copyOf(subjectAttributes);
    }

    @Override
    public Map<String, String> environment() {
        return Map.copyOf(environment);
    }
}
