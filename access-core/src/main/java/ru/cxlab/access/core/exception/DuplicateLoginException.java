package ru.cxlab.access.core.exception;

public class DuplicateLoginException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public DuplicateLoginException(String login) {
        super("DUPLICATE_LOGIN", "Login already exists: " + login);
    }
}
