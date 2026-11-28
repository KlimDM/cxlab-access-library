package ru.cxlab.access.core.exception;

public class DuplicateSodConstraintException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public DuplicateSodConstraintException(String constraintName) {
        super("DUPLICATE_SOD", "Separation of duties constraint already exists: " + constraintName);
    }
}
