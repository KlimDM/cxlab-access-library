package ru.cxlab.access.core.policy.condition;

import ru.cxlab.access.core.policy.AccessRequest;

public enum AttributeSource {

    SUBJECT,

    RESOURCE,

    ENVIRONMENT;

    public String valueIn(AccessRequest request, String name) {
        return switch (this) {
            case SUBJECT -> request.subjectAttributes().get(name);
            case RESOURCE -> request.resource().attributes().get(name);
            case ENVIRONMENT -> request.environment().get(name);
        };
    }
}
