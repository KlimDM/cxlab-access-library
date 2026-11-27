package ru.cxlab.access.core.policy;

import java.util.Map;
import java.util.Objects;
import ru.cxlab.access.token.session.Session;

public final class AccessRequests {

    private AccessRequests() {
    }

    public static AccessRequest build(AttributeProvider provider, Session session, String resourceType,
            String resourceId, String operation, Map<String, String> environment) {
        Objects.requireNonNull(provider, "provider");
        Objects.requireNonNull(session, "session");
        Resource bare = new Resource(resourceType, resourceId, Map.of());
        try {
            Map<String, String> resourceAttributes = resourceId == null
                    ? Map.of()
                    : provider.resourceAttributes(resourceType, resourceId);
            Map<String, String> subjectAttributes = provider.subjectAttributes(session.accountId());
            return new AccessRequest(session, subjectAttributes,
                    new Resource(resourceType, resourceId, resourceAttributes), operation, environment, false);
        } catch (RuntimeException e) {
            return new AccessRequest(session, Map.of(), bare, operation, environment, true);
        }
    }
}
