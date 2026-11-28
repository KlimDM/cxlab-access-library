package ru.cxlab.access.core.exception;

public class DuplicateRoleException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public DuplicateRoleException(String roleName) {
        super("DUPLICATE_ROLE", "Role already exists: " + roleName);
    }
}
