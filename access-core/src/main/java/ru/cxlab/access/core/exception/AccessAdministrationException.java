package ru.cxlab.access.core.exception;

public class AccessAdministrationException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String reasonCode;

    public AccessAdministrationException(String reasonCode, String message) {
        super(message);
        this.reasonCode = reasonCode;
    }

    public String reasonCode() {
        return reasonCode;
    }
}
