package ru.cxlab.access.core.policy.condition;

import ru.cxlab.access.core.policy.AccessRequest;

public record SubjectEqualsResource(String subjectAttribute, String resourceAttribute) implements Condition {

    public SubjectEqualsResource {
        AttributeNames.require(subjectAttribute, "subjectAttribute");
        AttributeNames.require(resourceAttribute, "resourceAttribute");
    }

    @Override
    public boolean evaluate(AccessRequest request) {
        String subjectValue = AttributeSource.SUBJECT.valueIn(request, subjectAttribute);
        String resourceValue = AttributeSource.RESOURCE.valueIn(request, resourceAttribute);
        return subjectValue != null && subjectValue.equals(resourceValue);
    }
}
