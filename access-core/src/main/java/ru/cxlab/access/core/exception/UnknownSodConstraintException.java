package ru.cxlab.access.core.exception;

public class UnknownSodConstraintException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public UnknownSodConstraintException(String constraintName) {
        super("UNKNOWN_SOD", "Unknown separation of duties constraint: " + constraintName);
    }
}
