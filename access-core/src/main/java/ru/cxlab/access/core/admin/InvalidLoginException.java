package ru.cxlab.access.core.admin;

public class InvalidLoginException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public InvalidLoginException() {
        super("INVALID_LOGIN", "Invalid login format: allowed Latin letters A-Z a-z, length 3-32");
    }
}
