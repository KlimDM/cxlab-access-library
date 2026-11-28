package ru.cxlab.access.core;

import java.lang.reflect.Method;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.exception.AccessDeniedException;
import ru.cxlab.access.core.policy.AccessRequest;
import ru.cxlab.access.core.policy.AttributeProvider;
import ru.cxlab.access.core.policy.Decision;
import ru.cxlab.access.core.policy.PublicAccess;
import ru.cxlab.access.core.policy.RequiresAuthentication;
import ru.cxlab.access.core.policy.RequiresPermission;
import ru.cxlab.access.token.session.Session;

public final class AccessEnforcer {

    public static final String NO_ANNOTATION = "NO_ANNOTATION";
    public static final String NO_RESOURCE_ID = "NO_RESOURCE_ID";
    public static final String INVALID_REQUEST = "INVALID_REQUEST";

    private final AccessControl accessControl;
    private final AttributeProvider attributeProvider;
    private final AuditLog auditLog;
    private final Clock clock;

    AccessEnforcer(AccessControl accessControl, AttributeProvider attributeProvider, AuditLog auditLog,
            Clock clock) {
        this.accessControl = Objects.requireNonNull(accessControl, "accessControl");
        this.attributeProvider = Objects.requireNonNull(attributeProvider, "attributeProvider");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Optional<Session> enforce(String token, Method method, Function<String, String> pathParameters) {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(pathParameters, "pathParameters");
        if (method.isAnnotationPresent(PublicAccess.class)) {
            return Optional.empty();
        }
        Session session = accessControl.authenticate(token);
        if (method.isAnnotationPresent(RequiresAuthentication.class)) {
            return Optional.of(session);
        }
        RequiresPermission requirement = method.getAnnotation(RequiresPermission.class);
        if (requirement == null) {
            throw deny(session, "method:" + method.getDeclaringClass().getSimpleName() + "." + method.getName(),
                    "invoke", NO_ANNOTATION);
        }
        String resourceId = null;
        if (!requirement.idParam().isEmpty()) {
            resourceId = pathParameters.apply(requirement.idParam());
            if (resourceId == null) {
                throw deny(session, requirement.resource() + ":?", requirement.operation(), NO_RESOURCE_ID);
            }
        }
        AccessRequest request;
        try {
            request = accessControl.request(attributeProvider, session, requirement.resource(), resourceId,
                    requirement.operation());
        } catch (IllegalArgumentException e) {
            throw deny(session, requirement.resource() + ":?", requirement.operation(), INVALID_REQUEST);
        }
        Decision decision = accessControl.decisionPoint().decide(request);
        if (!decision.permitted()) {
            throw new AccessDeniedException(decision.reason().name());
        }
        return Optional.of(session);
    }

    public Session authenticate(String token) {
        return accessControl.authenticate(token);
    }

    private AccessDeniedException deny(Session session, String object, String operation, String reason) {
        auditLog.append(new AuditRecord(clock.instant(), AuditEventType.ACCESS_DECISION,
                "account:" + session.accountId(), object, operation, "DENIED:" + reason));
        return new AccessDeniedException(reason);
    }
}
