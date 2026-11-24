package ru.cxlab.access.core.admin;

public class UnknownRoleException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public UnknownRoleException(String roleName) {
        super("UNKNOWN_ROLE", "Unknown role: " + roleName);
    }
}
