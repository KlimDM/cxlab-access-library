package ru.cxlab.access.core.exception;

import java.util.Objects;

public class AccessDeniedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String reason;

    public AccessDeniedException(String reason) {
        super("access denied");
        this.reason = Objects.requireNonNull(reason, "reason");
    }

    public String reason() {
        return reason;
    }
}
