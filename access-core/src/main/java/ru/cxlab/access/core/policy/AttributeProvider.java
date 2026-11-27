package ru.cxlab.access.core.policy;

import java.util.Map;

public interface AttributeProvider {

    Map<String, String> resourceAttributes(String resourceType, String resourceId);

    default Map<String, String> subjectAttributes(String accountId) {
        return Map.of();
    }
}
