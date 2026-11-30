package ru.cxlab.access.core.exception;

import java.util.Objects;
import ru.cxlab.access.core.policy.DecisionReason;

public class AccessDeniedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final DecisionReason reason;

    public AccessDeniedException(DecisionReason reason) {
        super("access denied");
        this.reason = Objects.requireNonNull(reason, "reason");
    }

    public DecisionReason reason() {
        return reason;
    }
}
