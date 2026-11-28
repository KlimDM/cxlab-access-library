package ru.cxlab.access.core.exception;

public class SodConflictException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public SodConflictException(String constraintName) {
        super("SOD_CONFLICT", "Separation of duties constraint violated: " + constraintName);
    }
}
