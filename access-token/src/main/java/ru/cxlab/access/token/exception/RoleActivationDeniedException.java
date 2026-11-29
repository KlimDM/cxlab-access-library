package ru.cxlab.access.token.exception;

public class RoleActivationDeniedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String reasonCode;

    public RoleActivationDeniedException(String reasonCode, String message) {
        super(message);
        this.reasonCode = reasonCode;
    }

    public String reasonCode() {
        return reasonCode;
    }
}
